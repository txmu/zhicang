"""Ziokt v1.3.0: Sovereign Title Export (Public Chain A -> Vault Chain S) & Return-to-Market Escrow Settlement.

Implements the complete dual-chain protocol:
1. Mine unique asset on Public Chain A -> irreversible `exported` title handoff to Sovereign Vault Chain S.
   - Chain A rejects all subsequent transfers and legacy bridge locks on exported originals.
   - Chain A preserves full mining provenance and export history queries.
   - Chain S verifies Chain A finality + target binding, deduplicates idempotently by asset_id,
     and adjudicates offline vault journals by strictly monotonic title version.
2. Fixed-price two-chain escrow order with single finality authority (Chain S):
   - Open order on S (exclusive lock on current title_version)
   - Fund escrow on A (verifies S open-order proof; one valid deposit per order)
   - Commit on S before deadline (verifies finalized canonical A deposit proof; atomic commit + title transfer)
   - Cancel on S at/after deadline if uncommitted (atomic abort + title unlock)
   - Settle on A (verifies S final decision proof; never refunds by A's local clock;
     permissionless relay, crash-restart safe, strictly once-only payout/refund to fixed order addresses).
3. Market listing view on A with delisting resilience (delisting hides UI entry without blocking S/A settlement).
"""
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


class SovereignMarketError(ValueError):
    """Protocol rejection error with machine-readable code."""
    def __init__(self, code: str, message: str):
        super().__init__(f'{code}: {message}')
        self.code = code
        self.message = message


def canonical_bytes(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')


def domain_hash(domain: str, value) -> str:
    return hashlib.sha256((domain + '\n').encode('utf-8') + canonical_bytes(value)).hexdigest()


def generate_keypair() -> tuple[bytes, str]:
    priv = secrets.token_bytes(32)
    pub = Ed25519PrivateKey.from_private_bytes(priv).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()
    return priv, pub


def sign_envelope(private_key: bytes, domain: str, payload: dict) -> dict:
    key = Ed25519PrivateKey.from_private_bytes(private_key)
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    sig = key.sign((domain + '\n').encode('utf-8') + canonical_bytes(payload)).hex()
    return {'domain': domain, 'public_key': pub, 'payload': payload, 'signature': sig}


def verify_envelope(envelope: dict, expected_domain: str, expected_pubkey: str | None = None) -> dict:
    if not isinstance(envelope, dict) or set(envelope) != {'domain', 'public_key', 'payload', 'signature'}:
        raise SovereignMarketError('INVALID_ENVELOPE', 'exact signed envelope required')
    if envelope['domain'] != expected_domain:
        raise SovereignMarketError('DOMAIN_MISMATCH', f'expected {expected_domain}')
    pub = envelope['public_key']
    if expected_pubkey is not None and pub != expected_pubkey:
        raise SovereignMarketError('AUTHORITY_MISMATCH', 'signer does not match expected authority')
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub)).verify(
            bytes.fromhex(envelope['signature']),
            (expected_domain + '\n').encode('utf-8') + canonical_bytes(envelope['payload']),
        )
    except (ValueError, TypeError, InvalidSignature) as exc:
        raise SovereignMarketError('INVALID_SIGNATURE', 'Ed25519 signature verification failed') from exc
    return envelope['payload']


class ChainValidatorSet:
    """Represents a chain's independent validator quorum (>2/3 weight) for finality proofs."""
    def __init__(self, chain_id: str, genesis_digest: str, rule_digest: str, validators: dict[str, tuple[bytes, int]]):
        self.chain_id = chain_id
        self.genesis_digest = genesis_digest
        self.rule_digest = rule_digest
        self._keys = {pub: priv for pub, (priv, _) in validators.items()}
        self.weights = {pub: int(w) for pub, (_, w) in validators.items()}
        self.total_weight = sum(self.weights.values())
        if self.total_weight <= 0:
            raise SovereignMarketError('INVALID_VALIDATORS', 'positive total validator weight required')

    def trust_anchor(self) -> dict:
        return {
            'chain_id': self.chain_id,
            'genesis_digest': self.genesis_digest,
            'rule_digest': self.rule_digest,
            'weights': dict(self.weights),
            'total_weight': self.total_weight,
        }

    def certify(self, proof_type: str, height: int, block_hash: str, record: dict, *, signers: list[str] | None = None) -> dict:
        chosen = list(self._keys) if signers is None else list(signers)
        body = {
            'schema': 'ziokt.finality-proof.v1',
            'proof_type': proof_type,
            'chain_id': self.chain_id,
            'genesis_digest': self.genesis_digest,
            'rule_digest': self.rule_digest,
            'height': int(height),
            'block_hash': block_hash,
            'record': record,
        }
        digest = domain_hash('Ziokt/finality-proof/v1', body)
        sigs = {}
        for pub in chosen:
            if pub in self._keys:
                key = Ed25519PrivateKey.from_private_bytes(self._keys[pub])
                sigs[pub] = key.sign(bytes.fromhex(digest)).hex()
        return {'body': body, 'digest': digest, 'signatures': sigs}


def verify_finality_proof(proof: dict, anchor: dict, expected_proof_type: str, *, canonical_blocks: set[str] | None = None) -> dict:
    if not isinstance(proof, dict) or set(proof) != {'body', 'digest', 'signatures'}:
        raise SovereignMarketError('INVALID_PROOF', 'malformed finality proof')
    body = proof['body']
    if body.get('schema') != 'ziokt.finality-proof.v1' or body.get('proof_type') != expected_proof_type:
        raise SovereignMarketError('PROOF_TYPE_MISMATCH', f'expected proof_type {expected_proof_type}')
    if (body.get('chain_id') != anchor['chain_id']
            or body.get('genesis_digest') != anchor['genesis_digest']
            or body.get('rule_digest') != anchor['rule_digest']):
        raise SovereignMarketError('CHAIN_MISMATCH', 'proof does not match pinned chain trust anchor')
    expected_digest = domain_hash('Ziokt/finality-proof/v1', body)
    if proof['digest'] != expected_digest:
        raise SovereignMarketError('PROOF_DIGEST_MISMATCH', 'proof digest tampered')
    if canonical_blocks is not None and body['block_hash'] not in canonical_blocks:
        raise SovereignMarketError('REORGED_PROOF', 'block hash is not on the canonical finalized chain')

    signed_weight = 0
    for pub, sig_hex in proof['signatures'].items():
        w = anchor['weights'].get(pub, 0)
        if w <= 0:
            continue
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub)).verify(
                bytes.fromhex(sig_hex), bytes.fromhex(expected_digest)
            )
            signed_weight += w
        except (ValueError, TypeError, InvalidSignature):
            continue
    if signed_weight * 3 <= anchor['total_weight'] * 2:
        raise SovereignMarketError('INSUFFICIENT_QUORUM', 'finality proof lacks >2/3 validator weight')
    return body


def compute_order_digest(order: dict) -> str:
    required = {
        'schema', 'source_genesis', 'settlement_genesis', 'asset_id', 'title_version',
        'seller', 'buyer', 'pay_asset', 'amount', 'seller_payout_addr', 'buyer_refund_addr',
        'deadline_height_s', 'nonce',
    }
    if not isinstance(order, dict) or set(order) != required or order['schema'] != 'ziokt.sovereign-order.v1':
        raise SovereignMarketError('INVALID_ORDER', 'exact sovereign order fields required')
    if type(order['title_version']) is not int or order['title_version'] < 1:
        raise SovereignMarketError('INVALID_ORDER', 'positive title_version required')
    if type(order['amount']) is not int or order['amount'] <= 0:
        raise SovereignMarketError('INVALID_ORDER', 'positive integer amount required')
    if type(order['deadline_height_s']) is not int or order['deadline_height_s'] < 1:
        raise SovereignMarketError('INVALID_ORDER', 'positive deadline_height_s required')
    return domain_hash('Ziokt/sovereign-order/v1', order)


class PublicChainA:
    """Public Chain A: mines unique assets, executes irreversible export, escrows market funds, settles strictly on S's finality proof."""
    def __init__(self, db_path: str | Path, validator_set: ChainValidatorSet):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.validators = validator_set
        self.anchor = validator_set.trust_anchor()
        self.db = sqlite3.connect(str(self.db_path), timeout=10)
        self.db.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self):
        with self.db:
            self.db.executescript('''
                CREATE TABLE IF NOT EXISTS chain_meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS blocks (height INTEGER PRIMARY KEY, block_hash TEXT NOT NULL, canonical INTEGER NOT NULL DEFAULT 1);
                CREATE TABLE IF NOT EXISTS balances (address TEXT NOT NULL, pay_asset TEXT NOT NULL, amount INTEGER NOT NULL, PRIMARY KEY(address, pay_asset));
                CREATE TABLE IF NOT EXISTS mined_assets (
                    asset_id TEXT PRIMARY KEY,
                    miner TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    mined_height INTEGER NOT NULL,
                    mined_tx TEXT NOT NULL,
                    status TEXT NOT NULL,
                    exported_to_genesis TEXT,
                    exported_to_rule TEXT,
                    exported_initial_owner TEXT,
                    export_height INTEGER,
                    export_block_hash TEXT,
                    export_proof_json TEXT
                );
                CREATE TABLE IF NOT EXISTS escrows (
                    order_digest TEXT PRIMARY KEY,
                    order_json TEXT NOT NULL,
                    settlement_genesis TEXT NOT NULL,
                    buyer TEXT NOT NULL,
                    pay_asset TEXT NOT NULL,
                    amount INTEGER NOT NULL,
                    deposit_height INTEGER NOT NULL,
                    deposit_block_hash TEXT NOT NULL,
                    deposit_proof_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    settled_decision TEXT,
                    settled_to TEXT,
                    settled_height INTEGER
                );
                CREATE TABLE IF NOT EXISTS market_listings (
                    order_digest TEXT PRIMARY KEY,
                    asset_id TEXT NOT NULL,
                    settlement_genesis TEXT NOT NULL,
                    title_version INTEGER NOT NULL,
                    listed INTEGER NOT NULL DEFAULT 1,
                    order_json TEXT NOT NULL
                );
            ''')
            if self.db.execute("SELECT 1 FROM chain_meta WHERE k='height'").fetchone() is None:
                self.db.execute("INSERT INTO chain_meta VALUES ('height', '0')")
                self.db.execute("INSERT INTO blocks VALUES (0, ?, 1)", (self.anchor['genesis_digest'],))

    def close(self):
        self.db.close()

    @property
    def height(self) -> int:
        return int(self.db.execute("SELECT v FROM chain_meta WHERE k='height'").fetchone()['v'])

    def advance_block(self, tag: str = 'block') -> tuple[int, str]:
        with self.db:
            h = self.height + 1
            bhash = domain_hash('A/block', {'genesis': self.anchor['genesis_digest'], 'h': h, 'tag': tag, 'nonce': secrets.token_hex(8)})
            self.db.execute("INSERT OR REPLACE INTO blocks VALUES (?, ?, 1)", (h, bhash))
            self.db.execute("UPDATE chain_meta SET v=? WHERE k='height'", (str(h),))
            return h, bhash

    def canonical_block_hashes(self) -> set[str]:
        return {r['block_hash'] for r in self.db.execute("SELECT block_hash FROM blocks WHERE canonical=1").fetchall()}

    def simulate_reorg_orphan_block(self, height: int) -> str:
        """Simulate a chain reorganization replacing block at `height` with a new canonical block (orphaning the old block hash)."""
        with self.db:
            new_hash = domain_hash('A/reorg', {'h': height, 'nonce': secrets.token_hex(8)})
            self.db.execute("UPDATE blocks SET block_hash=?, canonical=1 WHERE height=?", (new_hash, height))
            # Refund/drop any escrow whose deposit block was orphaned
            self.db.execute("DELETE FROM escrows WHERE deposit_height=? AND deposit_block_hash!=?", (height, new_hash))
            return new_hash

    def credit_balance(self, address: str, pay_asset: str, amount: int):
        with self.db:
            cur = self.balance(address, pay_asset)
            self.db.execute("INSERT OR REPLACE INTO balances VALUES (?, ?, ?)", (address, pay_asset, cur + int(amount)))

    def balance(self, address: str, pay_asset: str) -> int:
        row = self.db.execute("SELECT amount FROM balances WHERE address=? AND pay_asset=?", (address, pay_asset)).fetchone()
        return int(row['amount']) if row else 0

    def mine_unique_asset(self, miner_pubkey: str, serial: str) -> dict:
        h, bhash = self.advance_block(f'mine:{serial}')
        tx = domain_hash('A/mine-tx', {'miner': miner_pubkey, 'serial': serial, 'h': h})
        asset_id = domain_hash('Corium/mined-unique/v1', {'genesis': self.anchor['genesis_digest'], 'serial': serial, 'tx': tx})
        with self.db:
            self.db.execute(
                "INSERT INTO mined_assets(asset_id, miner, owner, mined_height, mined_tx, status) VALUES (?,?,?,?,?,'active')",
                (asset_id, miner_pubkey, miner_pubkey, h, tx)
            )
        return {'asset_id': asset_id, 'owner': miner_pubkey, 'mined_height': h, 'mined_tx': tx, 'block_hash': bhash}

    def query_asset(self, asset_id: str) -> dict | None:
        row = self.db.execute("SELECT * FROM mined_assets WHERE asset_id=?", (asset_id,)).fetchone()
        return dict(row) if row else None

    def transfer_asset(self, owner_priv: bytes, asset_id: str, new_owner: str) -> dict:
        row = self.query_asset(asset_id)
        if not row:
            raise SovereignMarketError('UNKNOWN_ASSET', 'asset not found on A')
        if row['status'] != 'active':
            raise SovereignMarketError('ASSET_EXPORTED', f'cannot transfer asset in status={row["status"]}')
        env = sign_envelope(owner_priv, 'A/transfer/v1', {'asset_id': asset_id, 'new_owner': new_owner})
        verify_envelope(env, 'A/transfer/v1', row['owner'])
        with self.db:
            self.db.execute("UPDATE mined_assets SET owner=? WHERE asset_id=?", (new_owner, asset_id))
        return {'asset_id': asset_id, 'owner': new_owner}

    def legacy_bridge_lock(self, owner_priv: bytes, asset_id: str) -> dict:
        row = self.query_asset(asset_id)
        if not row:
            raise SovereignMarketError('UNKNOWN_ASSET', 'asset not found on A')
        if row['status'] != 'active':
            raise SovereignMarketError('ASSET_EXPORTED', f'legacy bridge refuses asset in status={row["status"]}')
        env = sign_envelope(owner_priv, 'A/legacy-bridge/v1', {'asset_id': asset_id})
        verify_envelope(env, 'A/legacy-bridge/v1', row['owner'])
        with self.db:
            self.db.execute("UPDATE mined_assets SET status='bridge_locked' WHERE asset_id=?", (asset_id,))
        return {'asset_id': asset_id, 'status': 'bridge_locked'}

    def export_title(self, owner_priv: bytes, asset_id: str, target_anchor: dict, initial_owner_on_s: str) -> dict:
        row = self.query_asset(asset_id)
        if not row:
            raise SovereignMarketError('UNKNOWN_ASSET', 'asset not found on A')
        if row['status'] != 'active':
            raise SovereignMarketError('ALREADY_EXPORTED', f'asset cannot be exported from status={row["status"]}')
        export_payload = {
            'schema': 'ziokt.title-export.v1',
            'asset_id': asset_id,
            'source_chain_id': self.anchor['chain_id'],
            'source_genesis': self.anchor['genesis_digest'],
            'target_chain_id': target_anchor['chain_id'],
            'target_genesis': target_anchor['genesis_digest'],
            'target_rule_digest': target_anchor['rule_digest'],
            'initial_owner_on_s': initial_owner_on_s,
            'nonce': secrets.token_hex(16),
        }
        signed = sign_envelope(owner_priv, 'Corium/title-export/v1', export_payload)
        verify_envelope(signed, 'Corium/title-export/v1', row['owner'])
        h, bhash = self.advance_block(f'export:{asset_id[:12]}')
        record = {
            'export_envelope': signed,
            'asset_id': asset_id,
            'miner': row['miner'],
            'mined_height': row['mined_height'],
            'mined_tx': row['mined_tx'],
            'target_genesis': target_anchor['genesis_digest'],
            'target_rule_digest': target_anchor['rule_digest'],
            'initial_owner_on_s': initial_owner_on_s,
        }
        proof = self.validators.certify('title_export', h, bhash, record)
        with self.db:
            self.db.execute(
                """UPDATE mined_assets
                   SET status='exported', exported_to_genesis=?, exported_to_rule=?, exported_initial_owner=?,
                       export_height=?, export_block_hash=?, export_proof_json=?
                   WHERE asset_id=? AND status='active'""",
                (target_anchor['genesis_digest'], target_anchor['rule_digest'], initial_owner_on_s,
                 h, bhash, json.dumps(proof), asset_id)
            )
        return proof

    def list_order_on_market(self, order: dict) -> str:
        od = compute_order_digest(order)
        with self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO market_listings(order_digest, asset_id, settlement_genesis, title_version, listed, order_json) VALUES (?,?,?,?,1,?)",
                (od, order['asset_id'], order['settlement_genesis'], order['title_version'], json.dumps(order))
            )
        return od

    def delist_order_on_market(self, order_digest: str):
        with self.db:
            self.db.execute("UPDATE market_listings SET listed=0 WHERE order_digest=?", (order_digest,))

    def fund_escrow(self, buyer_priv: bytes, order: dict, open_order_proof: dict, s_anchor: dict) -> dict:
        od = compute_order_digest(order)
        if order['source_genesis'] != self.anchor['genesis_digest']:
            raise SovereignMarketError('CHAIN_MISMATCH', 'order source_genesis does not match Chain A')
        if order['settlement_genesis'] != s_anchor['genesis_digest']:
            raise SovereignMarketError('CHAIN_MISMATCH', 'order settlement_genesis does not match provided S anchor')
        # Verify S's finality proof that the order was opened and asset locked
        body = verify_finality_proof(open_order_proof, s_anchor, 'order_open')
        if body['record'].get('order_digest') != od or body['record'].get('title_version') != order['title_version']:
            raise SovereignMarketError('ORDER_MISMATCH', 'open-order proof does not match order digest or title_version')
        # Verify buyer signature
        fund_env = sign_envelope(buyer_priv, 'A/escrow-fund/v1', {'order_digest': od, 'amount': order['amount'], 'pay_asset': order['pay_asset']})
        verify_envelope(fund_env, 'A/escrow-fund/v1', order['buyer'])

        if self.db.execute("SELECT 1 FROM escrows WHERE order_digest=?", (od,)).fetchone() is not None:
            raise SovereignMarketError('DUPLICATE_DEPOSIT', 'order already funded on Chain A')
        bal = self.balance(order['buyer'], order['pay_asset'])
        if bal < order['amount']:
            raise SovereignMarketError('INSUFFICIENT_BALANCE', 'buyer balance insufficient for escrow')

        h, bhash = self.advance_block(f'fund:{od[:12]}')
        record = {
            'order_digest': od,
            'order': order,
            'buyer': order['buyer'],
            'pay_asset': order['pay_asset'],
            'amount': order['amount'],
            'deposit_height': h,
            'deposit_block_hash': bhash,
        }
        proof = self.validators.certify('escrow_deposit', h, bhash, record)
        with self.db:
            self.db.execute("UPDATE balances SET amount=? WHERE address=? AND pay_asset=?",
                            (bal - order['amount'], order['buyer'], order['pay_asset']))
            self.db.execute(
                """INSERT INTO escrows(order_digest, order_json, settlement_genesis, buyer, pay_asset, amount,
                   deposit_height, deposit_block_hash, deposit_proof_json, status)
                   VALUES (?,?,?,?,?,?,?,?,?,'funded')""",
                (od, json.dumps(order), s_anchor['genesis_digest'], order['buyer'], order['pay_asset'],
                 order['amount'], h, bhash, json.dumps(proof))
            )
        return proof

    def refund_by_local_timeout(self, order_digest: str):
        """Explicitly forbidden by protocol: Chain A must NEVER refund based on A's local clock/height."""
        raise SovereignMarketError('LOCAL_TIMEOUT_REFUND_FORBIDDEN', 'Chain A cannot refund without Chain S aborted finality proof')

    def settle_escrow(self, decision_proof: dict, s_anchor: dict, *, relayer: str = 'anyone') -> dict:
        """Permissionless, crash-restart-safe, once-only payout or refund strictly following Chain S final decision."""
        body = verify_finality_proof(decision_proof, s_anchor, 'order_decision')
        rec = body['record']
        od = rec['order_digest']
        decision = rec['decision']
        if decision not in ('committed', 'aborted'):
            raise SovereignMarketError('INVALID_DECISION', f'unknown decision {decision}')

        row = self.db.execute("SELECT * FROM escrows WHERE order_digest=?", (od,)).fetchone()
        if not row:
            raise SovereignMarketError('UNKNOWN_ESCROW', 'no escrow found on Chain A for order')
        if row['settlement_genesis'] != s_anchor['genesis_digest']:
            raise SovereignMarketError('CHAIN_MISMATCH', 'decision proof comes from wrong settlement chain')

        # Idempotent: repeated relay / restart / different relayer never pays twice!
        if row['status'] in ('paid_out', 'refunded'):
            return {
                'order_digest': od,
                'status': row['status'],
                'decision': row['settled_decision'],
                'recipient': row['settled_to'],
                'amount': row['amount'],
                'already_settled': True,
                'relayer': relayer,
            }

        order = json.loads(row['order_json'])
        recipient = order['seller_payout_addr'] if decision == 'committed' else order['buyer_refund_addr']
        new_status = 'paid_out' if decision == 'committed' else 'refunded'
        h, _ = self.advance_block(f'settle:{od[:12]}:{decision}')
        with self.db:
            cur = self.balance(recipient, row['pay_asset'])
            self.db.execute("INSERT OR REPLACE INTO balances VALUES (?, ?, ?)", (recipient, row['pay_asset'], cur + row['amount']))
            self.db.execute(
                "UPDATE escrows SET status=?, settled_decision=?, settled_to=?, settled_height=? WHERE order_digest=? AND status='funded'",
                (new_status, decision, recipient, h, od)
            )
        return {
            'order_digest': od,
            'status': new_status,
            'decision': decision,
            'recipient': recipient,
            'amount': row['amount'],
            'already_settled': False,
            'relayer': relayer,
        }


class VaultChainS:
    """Sovereign Vault Chain S: sole title authority, offline journal arbiter, exclusive order lock & commit/abort finality."""
    def __init__(self, db_path: str | Path, validator_set: ChainValidatorSet):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.validators = validator_set
        self.anchor = validator_set.trust_anchor()
        self.db = sqlite3.connect(str(self.db_path), timeout=10)
        self.db.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self):
        with self.db:
            self.db.executescript('''
                CREATE TABLE IF NOT EXISTS chain_meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS blocks (height INTEGER PRIMARY KEY, block_hash TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS titles (
                    asset_id TEXT PRIMARY KEY,
                    source_genesis TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    lock_order_digest TEXT,
                    status TEXT NOT NULL,
                    import_proof_digest TEXT NOT NULL,
                    exported_to_genesis TEXT
                );
                CREATE TABLE IF NOT EXISTS orders (
                    order_digest TEXT PRIMARY KEY,
                    order_json TEXT NOT NULL,
                    asset_id TEXT NOT NULL,
                    title_version INTEGER NOT NULL,
                    deadline_height INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    open_proof_json TEXT NOT NULL,
                    decision_proof_json TEXT
                );
            ''')
            if self.db.execute("SELECT 1 FROM chain_meta WHERE k='height'").fetchone() is None:
                self.db.execute("INSERT INTO chain_meta VALUES ('height', '0')")
                self.db.execute("INSERT INTO blocks VALUES (0, ?)", (self.anchor['genesis_digest'],))

    def close(self):
        self.db.close()

    @property
    def height(self) -> int:
        return int(self.db.execute("SELECT v FROM chain_meta WHERE k='height'").fetchone()['v'])

    def advance_block(self, tag: str = 's-block') -> tuple[int, str]:
        with self.db:
            h = self.height + 1
            bhash = domain_hash('S/block', {'genesis': self.anchor['genesis_digest'], 'h': h, 'tag': tag, 'nonce': secrets.token_hex(8)})
            self.db.execute("INSERT OR REPLACE INTO blocks VALUES (?, ?)", (h, bhash))
            self.db.execute("UPDATE chain_meta SET v=? WHERE k='height'", (str(h),))
            return h, bhash

    def get_title(self, asset_id: str) -> dict | None:
        row = self.db.execute("SELECT * FROM titles WHERE asset_id=?", (asset_id,)).fetchone()
        return dict(row) if row else None

    def get_order(self, order_digest: str) -> dict | None:
        row = self.db.execute("SELECT * FROM orders WHERE order_digest=?", (order_digest,)).fetchone()
        return dict(row) if row else None

    def import_title(self, export_proof: dict, source_anchor: dict, *, canonical_source_blocks: set[str] | None = None, relayer: str = 'anyone') -> dict:
        body = verify_finality_proof(export_proof, source_anchor, 'title_export', canonical_blocks=canonical_source_blocks)
        rec = body['record']
        if rec['target_genesis'] != self.anchor['genesis_digest'] or rec['target_rule_digest'] != self.anchor['rule_digest']:
            raise SovereignMarketError('WRONG_TARGET_VAULT', 'export proof targets a different vault chain')
        asset_id = rec['asset_id']
        existing = self.get_title(asset_id)
        if existing is not None:
            if existing['import_proof_digest'] == export_proof['digest']:
                # Idempotent deduplication: repeated submission returns identical record
                return {**existing, 'deduplicated': True, 'relayer': relayer}
            raise SovereignMarketError('DUPLICATE_ASSET', 'asset_id already registered with a different proof')
        self.advance_block(f'import:{asset_id[:12]}')
        with self.db:
            self.db.execute(
                "INSERT INTO titles(asset_id, source_genesis, owner, version, lock_order_digest, status, import_proof_digest) VALUES (?,?,?,1,NULL,'held',?)",
                (asset_id, source_anchor['genesis_digest'], rec['initial_owner_on_s'], export_proof['digest'])
            )
        return {**self.get_title(asset_id), 'deduplicated': False, 'relayer': relayer}

    def apply_offline_transfer(self, signed_transfer: dict) -> dict:
        """Accepts a holder-signed offline vault journal step; S strictly arbitrates conflicts by version."""
        payload = verify_envelope(signed_transfer, 'S/offline-transfer/v1')
        asset_id = payload['asset_id']
        title = self.get_title(asset_id)
        if not title or title['status'] != 'held':
            raise SovereignMarketError('INVALID_TITLE', 'active title required on S')
        if title['lock_order_digest'] is not None:
            raise SovereignMarketError('TITLE_LOCKED', 'title is exclusively locked by an active order')
        if signed_transfer['public_key'] != title['owner']:
            raise SovereignMarketError('NOT_OWNER', 'offline transfer not signed by current owner')
        if payload['version'] != title['version']:
            raise SovereignMarketError('VERSION_CONFLICT', f'stale or conflicting version {payload["version"]} != {title["version"]}')
        self.advance_block(f'offline-xfer:{asset_id[:12]}')
        with self.db:
            self.db.execute("UPDATE titles SET owner=?, version=version+1 WHERE asset_id=? AND version=?",
                            (payload['new_owner'], asset_id, title['version']))
        return self.get_title(asset_id)

    def export_title_to_another_vault(self, owner_priv: bytes, asset_id: str, target_anchor: dict, initial_owner_on_s2: str) -> dict:
        """Reuse the exact same sovereign title handoff protocol so buyer can migrate asset to their own vault chain S2."""
        title = self.get_title(asset_id)
        if not title or title['status'] != 'held':
            raise SovereignMarketError('INVALID_TITLE', 'active held title required on S')
        if title['lock_order_digest'] is not None:
            raise SovereignMarketError('TITLE_LOCKED', 'cannot export locked title')
        payload = {
            'schema': 'ziokt.title-export.v1',
            'asset_id': asset_id,
            'source_chain_id': self.anchor['chain_id'],
            'source_genesis': self.anchor['genesis_digest'],
            'target_chain_id': target_anchor['chain_id'],
            'target_genesis': target_anchor['genesis_digest'],
            'target_rule_digest': target_anchor['rule_digest'],
            'initial_owner_on_s': initial_owner_on_s2,
            'from_version': title['version'],
            'nonce': secrets.token_hex(16),
        }
        signed = sign_envelope(owner_priv, 'Corium/title-export/v1', payload)
        verify_envelope(signed, 'Corium/title-export/v1', title['owner'])
        h, bhash = self.advance_block(f're-export:{asset_id[:12]}')
        proof = self.validators.certify('title_export', h, bhash, {
            'export_envelope': signed,
            'asset_id': asset_id,
            'target_genesis': target_anchor['genesis_digest'],
            'target_rule_digest': target_anchor['rule_digest'],
            'initial_owner_on_s': initial_owner_on_s2,
        })
        with self.db:
            self.db.execute("UPDATE titles SET status='exported', exported_to_genesis=? WHERE asset_id=?",
                            (target_anchor['genesis_digest'], asset_id))
        return proof

    def open_order(self, seller_priv: bytes, order: dict) -> dict:
        od = compute_order_digest(order)
        if order['settlement_genesis'] != self.anchor['genesis_digest']:
            raise SovereignMarketError('CHAIN_MISMATCH', 'order targets a different settlement chain')
        signed = sign_envelope(seller_priv, 'S/open-order/v1', {'order_digest': od, 'order': order})
        verify_envelope(signed, 'S/open-order/v1', order['seller'])

        title = self.get_title(order['asset_id'])
        if not title or title['status'] != 'held':
            raise SovereignMarketError('INVALID_TITLE', 'held title not found on S')
        if title['owner'] != order['seller']:
            raise SovereignMarketError('NOT_OWNER', 'seller does not own title on S')
        if title['version'] != order['title_version']:
            raise SovereignMarketError('STALE_VERSION', f'order title_version {order["title_version"]} != current {title["version"]}')
        if title['lock_order_digest'] is not None:
            raise SovereignMarketError('EXCLUSIVE_LOCK_CONFLICT', 'title version already has an exclusive active order lock')
        if order['deadline_height_s'] <= self.height:
            raise SovereignMarketError('EXPIRED_DEADLINE', 'deadline_height_s must be in the future')

        h, bhash = self.advance_block(f'open:{od[:12]}')
        open_proof = self.validators.certify('order_open', h, bhash, {
            'order_digest': od,
            'asset_id': order['asset_id'],
            'title_version': order['title_version'],
            'seller': order['seller'],
            'buyer': order['buyer'],
            'deadline_height_s': order['deadline_height_s'],
        })
        with self.db:
            self.db.execute("UPDATE titles SET lock_order_digest=? WHERE asset_id=? AND version=? AND lock_order_digest IS NULL",
                            (od, order['asset_id'], order['title_version']))
            self.db.execute(
                "INSERT INTO orders(order_digest, order_json, asset_id, title_version, deadline_height, status, open_proof_json) VALUES (?,?,?,?,?,'open',?)",
                (od, json.dumps(order), order['asset_id'], order['title_version'], order['deadline_height_s'], json.dumps(open_proof))
            )
        return open_proof

    def commit_order(self, order_digest: str, deposit_proof: dict, a_anchor: dict, *, canonical_a_blocks: set[str] | None = None) -> dict:
        row = self.get_order(order_digest)
        if not row:
            raise SovereignMarketError('UNKNOWN_ORDER', 'order not found on S')
        if row['status'] == 'committed':
            return json.loads(row['decision_proof_json'])
        if row['status'] != 'open':
            raise SovereignMarketError('ORDER_CLOSED', f'order already finalized as {row["status"]}')
        if self.height >= row['deadline_height']:
            raise SovereignMarketError('DEADLINE_PASSED', 'cannot commit order at or after deadline_height_s')

        order = json.loads(row['order_json'])
        if order['source_genesis'] != a_anchor['genesis_digest']:
            raise SovereignMarketError('CHAIN_MISMATCH', 'deposit proof chain does not match order source_genesis')
        body = verify_finality_proof(deposit_proof, a_anchor, 'escrow_deposit', canonical_blocks=canonical_a_blocks)
        rec = body['record']
        if (rec.get('order_digest') != order_digest
                or rec.get('pay_asset') != order['pay_asset']
                or rec.get('amount') != order['amount']
                or rec.get('buyer') != order['buyer']):
            raise SovereignMarketError('DEPOSIT_MISMATCH', 'deposit proof order/asset/amount/buyer mismatch')

        h, bhash = self.advance_block(f'commit:{order_digest[:12]}')
        decision_proof = self.validators.certify('order_decision', h, bhash, {
            'order_digest': order_digest,
            'decision': 'committed',
            'asset_id': order['asset_id'],
            'new_owner': order['buyer'],
            'new_version': order['title_version'] + 1,
            'deposit_proof_digest': deposit_proof['digest'],
        })
        with self.db:
            self.db.execute(
                "UPDATE titles SET owner=?, version=version+1, lock_order_digest=NULL WHERE asset_id=? AND lock_order_digest=?",
                (order['buyer'], order['asset_id'], order_digest)
            )
            self.db.execute(
                "UPDATE orders SET status='committed', decision_proof_json=? WHERE order_digest=? AND status='open'",
                (json.dumps(decision_proof), order_digest)
            )
        return decision_proof

    def cancel_order(self, order_digest: str) -> dict:
        row = self.get_order(order_digest)
        if not row:
            raise SovereignMarketError('UNKNOWN_ORDER', 'order not found on S')
        if row['status'] == 'aborted':
            return json.loads(row['decision_proof_json'])
        if row['status'] != 'open':
            raise SovereignMarketError('ORDER_CLOSED', f'order already finalized as {row["status"]}')
        if self.height < row['deadline_height']:
            raise SovereignMarketError('DEADLINE_NOT_REACHED', f'current height {self.height} < deadline {row["deadline_height"]}')

        order = json.loads(row['order_json'])
        h, bhash = self.advance_block(f'abort:{order_digest[:12]}')
        decision_proof = self.validators.certify('order_decision', h, bhash, {
            'order_digest': order_digest,
            'decision': 'aborted',
            'asset_id': order['asset_id'],
        })
        with self.db:
            self.db.execute("UPDATE titles SET lock_order_digest=NULL WHERE asset_id=? AND lock_order_digest=?",
                            (order['asset_id'], order_digest))
            self.db.execute(
                "UPDATE orders SET status='aborted', decision_proof_json=? WHERE order_digest=? AND status='open'",
                (json.dumps(decision_proof), order_digest)
            )
        return decision_proof


def market_order_view(chain_a: PublicChainA, chain_s: VaultChainS, order_digest: str) -> dict:
    """Unified Market UI view showing provenance, settlement chain, active title version, and exact 6-state lifecycle."""
    listing = chain_a.db.execute("SELECT * FROM market_listings WHERE order_digest=?", (order_digest,)).fetchone()
    escrow = chain_a.db.execute("SELECT * FROM escrows WHERE order_digest=?", (order_digest,)).fetchone()
    s_order = chain_s.get_order(order_digest)
    if not listing and not s_order:
        raise SovereignMarketError('UNKNOWN_ORDER', 'order not found')
    order = json.loads((listing['order_json'] if listing else s_order['order_json']))
    asset_a = chain_a.query_asset(order['asset_id'])
    title_s = chain_s.get_title(order['asset_id'])

    if escrow and escrow['status'] == 'paid_out':
        stage = 'paid_out'
    elif escrow and escrow['status'] == 'refunded':
        stage = 'refunded'
    elif s_order and s_order['status'] == 'committed':
        stage = 'committed_awaiting_payout'
    elif s_order and s_order['status'] == 'aborted':
        stage = 'aborted_awaiting_refund' if escrow else 'aborted'
    elif escrow and escrow['status'] == 'funded':
        stage = 'funded'
    else:
        stage = 'awaiting_deposit'

    return {
        'order_digest': order_digest,
        'listed_on_a_market': bool(listing['listed']) if listing else False,
        'asset_id': order['asset_id'],
        'mining_origin': {
            'miner': asset_a['miner'] if asset_a else None,
            'mined_height': asset_a['mined_height'] if asset_a else None,
            'status_on_a': asset_a['status'] if asset_a else None,
        },
        'settlement_genesis': order['settlement_genesis'],
        'active_title_version': title_s['version'] if title_s else None,
        'active_title_owner': title_s['owner'] if title_s else None,
        'stage': stage,
    }
