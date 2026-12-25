#!/usr/bin/env python3
"""Permissionless Lightweight Air-Gapped Personal Vault Chain S (Corium v1.5.4).

Default custody & delivery architecture for Ziokt/Corium sovereign property:
  - Anyone can permissionlessly initialize their own lightweight, zero-network Corium vault chain S
    (`init`), holding local genesis, validator key, Ed25519 title key, and unified `sovereign_market_escrow`
    schema without needing Chain A's stake holders or an always-on network daemon.
  - Assets mined/issued on Chain A are permanently sealed (`bridge_seal`) and imported into offline S via
    portable file bundles (`import-anchor`, `import-seal`).
  - When trading with a stranger back on Chain A (or any counterparty), offline S signs & mines
    `sovereign_order_open` and exports a portable `corium.airgapped-bundle.v1` (`open-order`) bound to a
    buyer/seller-chosen `finality_policy` (`independent_witnesses` or `mutually_agreed_checkpoint`),
    imports Chain A's deposit proof (`commit-fund`), atomically transfers `bridge_title_heads`, and exports
    the portable `commit_bundle.json` for settlement on A — without granting A's stake holders any governance
    or veto power over S.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import sqlite3
import subprocess
import sys

CORIUM_ROOT = Path(__file__).resolve().parent
if str(CORIUM_ROOT) not in sys.path:
    sys.path.insert(0, str(CORIUM_ROOT))

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import bridge_assets as B
import native_market_engine as M
import settlement_assets as T
import title_tools as Tools

BUNDLE_SCHEMA = 'corium.airgapped-bundle.v1'
VAULT_CONFIG_SCHEMA = 'corium.personal-vault-chain.v1'


def _extract_corix_schema(fn_name: str) -> str:
    src = (CORIUM_ROOT / 'corix_v108.sh').read_text(encoding='utf-8')
    body = src.split(fn_name + '() {', 1)[1].split('\n}\n', 1)[0]
    sql = re.search(r'db_init "\$[A-Z_]+" "(.*?)\n    "', body, re.S).group(1)
    return re.sub(r'^\s*#', '--', sql, flags=re.M).replace('\\"', '"')


class PersonalVaultChain:
    """Self-contained, air-gapped lightweight personal Corium settlement chain S."""

    def __init__(self, home: Path | str, network: str | None = None):
        self.home = Path(home).resolve()
        self.config_path = self.home / 'vault_config.json'
        if network is None and self.config_path.exists():
            cfg = json.loads(self.config_path.read_text(encoding='utf-8'))
            network = cfg['network']
        self.network = network or 'personal-vault-s'
        self.root = self.home / 'corium'
        self.net_dir = self.root / 'var/lib/corix/networks' / self.network
        self.chain_db = self.net_dir / 'blockchain/chain.db'
        self.forum_db = self.net_dir / 'forum/forum.db'
        self.dht_db = self.root / 'var/lib/corix/p2p/dht.db'
        self.etc_dir = self.root / 'etc/corix/networks' / self.network
        self.validator_key_path = self.etc_dir / 'identity.key'
        self.owner_key_path = self.home / 'owner_ed25519.pem'

    def _env(self) -> dict[str, str]:
        env = dict(os.environ)
        env.update({
            'CORIUM_ROOT': str(self.root),
            'CORIUM_NETWORK_ID_OVERRIDE': self.network,
            'CORIUM_TEST_NO_DAEMONS': '1',
            'CORIUM_NONINTERACTIVE': '1',
            'CORIUM_AIRGAPPED': '1',
        })
        return env

    def run_core(self, cmd: str, check: bool = True, timeout: int = 180) -> subprocess.CompletedProcess:
        script = f'set -e; source {shlex.quote(str(CORIUM_ROOT / "corix_v108.sh"))}\n{cmd}'
        proc = subprocess.run(
            ['bash', '-c', script],
            cwd=str(CORIUM_ROOT),
            env=self._env(),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if check and proc.returncode != 0:
            raise RuntimeError(f'Corium vault command failed ({proc.returncode}): {cmd}\n{proc.stdout}\n{proc.stderr}')
        return proc

    def load_validator_key(self):
        return serialization.load_pem_private_key(self.validator_key_path.read_bytes(), password=None)

    def load_owner_key(self) -> Ed25519PrivateKey:
        return serialization.load_pem_private_key(self.owner_key_path.read_bytes(), password=None)

    def owner_pub_hex(self) -> str:
        return self.load_owner_key().public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()

    def owner_address(self) -> str:
        return Tools.key_address(self.load_owner_key())['owner']

    def _scope(self, **kw) -> dict:
        with sqlite3.connect(self.chain_db) as db:
            cid, _ = B.context(db, self.network)
        return dict(network_id=self.network, chain_id=cid, **kw)

    def _submit_bridge(self, kind: str, payload: dict, check: bool = True) -> subprocess.CompletedProcess:
        fp = self.home / f'.tmp_{kind}.json'
        fp.write_text(json.dumps(payload, sort_keys=True), encoding='utf-8')
        fp.chmod(0o600)
        try:
            return self.run_core('corix_bridge submit ' + kind + ' ' + shlex.quote(str(fp)), check=check)
        finally:
            if fp.exists():
                fp.unlink()

    def init(self, nns_maturity_height: int = 1) -> dict:
        """Permissionlessly initialize a lightweight air-gapped personal Corium vault chain S."""
        if type(nns_maturity_height) is not int or not 1 <= nns_maturity_height <= 2147483647:
            raise ValueError("invalid NNS maturity height")
        self.home.mkdir(parents=True, exist_ok=True)
        self.home.chmod(0o700)
        self.etc_dir.mkdir(parents=True, exist_ok=True)

        for db_path, fn_name in [
            (self.chain_db, '_init_blockchain_db'),
            (self.forum_db, '_init_app_db'),
            (self.dht_db, '_init_dht_db'),
        ]:
            db_path.parent.mkdir(parents=True, exist_ok=True)
            with sqlite3.connect(db_path) as db:
                db.executescript(_extract_corix_schema(fn_name))

        val_key = ec.generate_private_key(ec.SECP256K1())
        val_pem = val_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode('utf-8').rstrip('\n')
        val_id = hashlib.sha256(val_pem.encode('utf-8')).hexdigest()
        self.validator_key_path.write_bytes(
            val_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        )
        self.validator_key_path.chmod(0o600)
        (self.etc_dir / 'identity.key.pub').write_text(val_pem + '\n', encoding='utf-8')

        res_payload = json.dumps([{'owner_id': val_id, 'domains': ['corium'], 'nns_maturity_height': nns_maturity_height}], separators=(',', ':'))
        res_sig = val_key.sign(res_payload.encode('utf-8'), ec.ECDSA(hashes.SHA256())).hex()
        genesis_doc = {
            'timestamp': 0,
            'genesis_validators': [{'public_key': val_pem, 'stake': 1000}],
            'nomen_genesis_commitment': {'reservations_payload': res_payload, 'signature': res_sig},
        }
        (self.etc_dir / 'genesis.json').write_text(json.dumps(genesis_doc), encoding='utf-8')
        for p in self.root.rglob('*'):
            if p.is_dir():
                p.chmod(0o700)

        self.run_core(
            'mkdir -p "$BUILD_TMP_DIR_BASE" "$INSTALLED_DB" "$P2P_DIR/objects"; '
            'forum_init; blockchain_create_genesis_block; _update_chain_state_cache; '
            'blockchain_create_transaction set_nickname \'{"nickname":"personal-vault-s"}\'; '
            'blockchain_mine_block'
        )

        # Generate local Ed25519 title custody key
        if not self.owner_key_path.exists():
            owner_key = Ed25519PrivateKey.generate()
            self.owner_key_path.write_bytes(
                owner_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
            self.owner_key_path.chmod(0o600)

        # Pre-initialize unified default `sovereign_market_escrow` schema (v1.3.4+)
        sql_001 = (CORIUM_ROOT / 'templates/sovereign_market_escrow/schema/001.sql').read_text(encoding='utf-8')
        with sqlite3.connect(self.chain_db) as db:
            db.executescript(sql_001)
            M.ensure_tables(db)
            cid, genesis = B.context(db, self.network)
            height = db.execute('SELECT MAX(height) FROM blocks').fetchone()[0]
            validators = B.native_validators(db)

        cfg = {
            'schema': VAULT_CONFIG_SCHEMA,
            'version': '1.5.4',
            'mode': 'lightweight_airgapped_personal_vault',
            'airgapped': True,
            'network': self.network,
            'chain_id': cid,
            'genesis': genesis,
            'owner_address': self.owner_address(),
            'owner_public_key_hex': self.owner_pub_hex(),
            'validators': validators,
            'default_finality_modes': list(M.FINALITY_MODES),
            'initial_height': int(height),
        }
        self.config_path.write_text(json.dumps(cfg, indent=2, sort_keys=True) + '\n', encoding='utf-8')
        self.config_path.chmod(0o600)
        return cfg

    def export_anchor(self, out_path: Path | str | None = None) -> dict:
        """Export this chain's portable trust anchor (for offline import into Chain A or counterparty)."""
        with sqlite3.connect(self.chain_db) as db:
            cid, g = B.context(db, self.network)
            validators = B.native_validators(db)
            genesis_hash = db.execute('SELECT hash FROM blocks WHERE height=0').fetchone()[0]
            tip_h, tip_ts = db.execute('SELECT height, timestamp FROM blocks ORDER BY height DESC LIMIT 1').fetchone()
        anchor = {
            'schema': 'corium.trust-anchor.v1',
            'network': self.network,
            'chain_id': cid,
            'genesis': g,
            'validators': validators,
            'anchor_height': 0,
            'anchor_hash': genesis_hash,
            'tip_height': int(tip_h),
            'tip_timestamp': int(tip_ts),
        }
        if out_path is not None:
            Path(out_path).write_text(json.dumps(anchor, indent=2, sort_keys=True) + '\n', encoding='utf-8')
        return anchor

    def import_anchor(self, anchor: dict | Path | str, trust_seconds: int = 86400 * 30) -> dict:
        """Offline-import another chain's trust anchor (e.g. Public Chain A) via native `bridge_client_create`."""
        if isinstance(anchor, (str, Path)):
            anchor = json.loads(Path(anchor).read_text(encoding='utf-8'))
        with sqlite3.connect(self.chain_db) as db:
            stamp = int(db.execute('SELECT timestamp FROM blocks ORDER BY height DESC LIMIT 1').fetchone()[0])
        p = self._scope(
            remote_network=anchor['network'],
            remote_genesis=anchor['genesis'],
            validators=anchor['validators'],
            trust_until=stamp + trust_seconds,
            anchor_height=int(anchor['anchor_height']),
            anchor_hash=anchor['anchor_hash'],
        )
        p['approvals'] = [B.signature(self.load_validator_key(), 'admin/bridge_client_create', p)]
        self._submit_bridge('bridge_client_create', p)
        self.run_core('blockchain_mine_block')
        return {'imported_chain_id': anchor['chain_id'], 'remote_network': anchor['network']}

    def import_seal_packet(self, packet: dict | Path | str) -> dict:
        """Offline-import a Chain A `bridge_seal` checkpoint proof into S via native `bridge_title_register`."""
        if isinstance(packet, (str, Path)):
            packet = json.loads(Path(packet).read_text(encoding='utf-8'))
        self._submit_bridge('bridge_title_register', self._scope(packet=packet))
        self.run_core('corix_bridge mine')
        asset_id = packet['event']['asset_id']
        return json.loads(self.run_core('corix_bridge title-status ' + asset_id).stdout.splitlines()[-1])

    def _mine_confirmations(self, count: int, tag: str) -> None:
        for i in range(max(0, count)):
            self.run_core(
                'blockchain_create_transaction set_nickname '
                + shlex.quote(json.dumps({'nickname': f'{tag}-{i}-{secrets.token_hex(3)}'}))
            )
            self.run_core('blockchain_mine_block')

    def open_order_offline(
        self,
        source_chain_id: str,
        asset_id: str,
        buyer_owner_s: str,
        pay_asset_kind: str,
        pay_token_id: str,
        buyer_account_a: str,
        seller_payout_account_a: str,
        finality_policy: dict,
        deadline_blocks: int = 20,
        min_confirmations: int = 2,
        out_path: Path | str | None = None,
        decision_deadline_a: int | None = None,
        seller_bond: dict | None = None,
    ) -> dict:
        """Offline sign & mine `sovereign_order_open` on S and export a portable `open_bundle.json`."""
        with sqlite3.connect(self.chain_db) as db:
            s_cid, _ = B.context(db, self.network)
            cur_h = int(db.execute('SELECT MAX(height) FROM blocks').fetchone()[0])
            head = T.head(db, asset_id)
        B.require(head is not None, 'asset_id not registered on this personal vault chain S')
        order = {
            'schema': 'corium.native-market-order.v1',
            'source_chain_id': source_chain_id,
            'settlement_chain_id': s_cid,
            'asset_id': asset_id,
            'title_version': int(head['state']['sequence']),
            'seller_owner': self.owner_address(),
            'buyer_owner': buyer_owner_s,
            'pay_asset_kind': pay_asset_kind,
            'pay_token_id': pay_token_id,
            'buyer_account_a': buyer_account_a,
            'seller_payout_account_a': seller_payout_account_a,
            'buyer_refund_account_a': buyer_account_a,
            'deadline_height_s': cur_h + deadline_blocks,
            'finality_policy': finality_policy,
            'nonce': secrets.token_hex(16),
        }
        if decision_deadline_a is not None:
            order['decision_deadline_a'] = int(decision_deadline_a)
        if seller_bond is not None:
            order['seller_bond_asset_kind'] = seller_bond.get('asset_kind', 'zkn')
            order['seller_bond_token_id'] = seller_bond['token_id']
            order['seller_bond_account_a'] = seller_bond['account_a']
        od = M.order_digest(order)
        sig = self.load_owner_key().sign(
            b'corium/sovereign-order-open/v1\n' + M.canonical({'order_digest': od, 'order': order})
        ).hex()
        self.run_core(
            'blockchain_create_transaction sovereign_order_open '
            + shlex.quote(json.dumps({
                'order': order,
                'seller_public_key': self.owner_pub_hex(),
                'seller_signature': sig,
            }))
        )
        self.run_core('blockchain_mine_block')
        self._mine_confirmations(min_confirmations - 1, 'vault-open-fin')
        with sqlite3.connect(self.chain_db) as db:
            open_proof = M.build_market_proof(
                db, self.network, 'open', od, [self.load_validator_key()], min_confirmations=min_confirmations
            )
        bundle = {
            'schema': BUNDLE_SCHEMA,
            'stage': 'open',
            'order_digest': od,
            'order': order,
            'open_proof': open_proof,
        }
        if out_path is not None:
            Path(out_path).write_text(json.dumps(bundle, indent=2, sort_keys=True) + '\n', encoding='utf-8')
        return bundle

    def commit_fund_offline(
        self,
        fund_bundle: dict | Path | str,
        min_confirmations: int = 2,
        out_path: Path | str | None = None,
    ) -> dict:
        """Offline-import Chain A's `fund_bundle.json`, commit transfer on S, and export `commit_bundle.json`."""
        if isinstance(fund_bundle, (str, Path)):
            fund_bundle = json.loads(Path(fund_bundle).read_text(encoding='utf-8'))
        od = fund_bundle['order_digest']
        fund_proof = fund_bundle['fund_proof']
        self.run_core(
            'blockchain_create_transaction sovereign_order_commit '
            + shlex.quote(json.dumps({'order_digest': od, 'fund_proof': fund_proof}))
        )
        self.run_core('blockchain_mine_block')
        self._mine_confirmations(min_confirmations - 1, 'vault-commit-fin')
        with sqlite3.connect(self.chain_db) as db:
            decision_proof = M.build_market_proof(
                db, self.network, 'decision', od, [self.load_validator_key()], min_confirmations=min_confirmations
            )
        bundle = {
            'schema': BUNDLE_SCHEMA,
            'stage': 'decision',
            'order_digest': od,
            'decision': decision_proof['body']['decision'],
            'decision_proof': decision_proof,
        }
        if out_path is not None:
            Path(out_path).write_text(json.dumps(bundle, indent=2, sort_keys=True) + '\n', encoding='utf-8')
        return bundle

    def status(self) -> dict:
        with sqlite3.connect(self.chain_db) as db:
            cid, genesis = B.context(db, self.network)
            height = int(db.execute('SELECT MAX(height) FROM blocks').fetchone()[0])
            titles = []
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='bridge_title_heads'").fetchone():
                for (aid,) in db.execute('SELECT asset_id FROM bridge_title_heads ORDER BY asset_id').fetchall():
                    h = T.head(db, aid)
                    titles.append({
                        'asset_id': aid,
                        'owner': h['state']['owner'],
                        'sequence': h['state']['sequence'],
                        'kind': h['state']['descriptor']['kind'],
                    })
            orders = []
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='sovereign_market_orders'").fetchone():
                for r in db.execute(
                    'SELECT order_digest, asset_id, title_version, status FROM sovereign_market_orders ORDER BY open_height DESC'
                ).fetchall():
                    orders.append({'order_digest': r[0], 'asset_id': r[1], 'title_version': r[2], 'status': r[3]})
        return {
            'schema': VAULT_CONFIG_SCHEMA,
            'mode': 'lightweight_airgapped_personal_vault',
            'airgapped': True,
            'network': self.network,
            'chain_id': cid,
            'genesis': genesis,
            'owner_address': self.owner_address(),
            'height': height,
            'titles_count': len(titles),
            'titles': titles,
            'orders_count': len(orders),
            'orders': orders,
        }


def build_timeout_abort_bundle(
    order: dict,
    witness_attestations: list[dict],
    out_path: Path | str | None = None,
) -> dict:
    """Assemble a portable `timeout_abort` settlement bundle for Chain A when a solo-S seller ghosts."""
    od = M.order_digest(order)
    B.require(order.get('decision_deadline_a') is not None, 'order must include decision_deadline_a')
    body = M.timeout_abort_body(
        od,
        order['settlement_chain_id'],
        order['source_chain_id'],
        order['asset_id'],
        int(order['title_version']),
        int(order['decision_deadline_a']),
    )
    decision_proof = {
        'body': body,
        'external_attestations': list(witness_attestations),
    }
    bundle = {
        'schema': BUNDLE_SCHEMA,
        'stage': 'timeout_abort',
        'order_digest': od,
        'decision': 'timeout_abort',
        'decision_proof': decision_proof,
    }
    if out_path is not None:
        Path(out_path).write_text(json.dumps(bundle, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    return bundle


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Corium Lightweight Air-Gapped Personal Vault Chain CLI (v1.5.4)')
    sub = parser.add_subparsers(dest='command', required=True)

    p_init = sub.add_parser('init', help='Permissionlessly create a lightweight air-gapped personal vault chain S')
    p_init.add_argument('--home', required=True)
    p_init.add_argument('--network', default='personal-vault-s')
    p_init.add_argument('--nns-maturity-height',type=int,default=1)

    p_st = sub.add_parser('status', help='Inspect personal vault chain S height, titles, and orders')
    p_st.add_argument('--home', required=True)

    p_ea = sub.add_parser('export-anchor', help='Export portable trust anchor JSON for offline transfer')
    p_ea.add_argument('--home', required=True)
    p_ea.add_argument('--out', required=True)

    p_ia = sub.add_parser('import-anchor', help='Offline-import remote chain trust anchor JSON')
    p_ia.add_argument('--home', required=True)
    p_ia.add_argument('--anchor', required=True)

    p_is = sub.add_parser('import-seal', help='Offline-import Chain A bridge_seal proof packet JSON into S')
    p_is.add_argument('--home', required=True)
    p_is.add_argument('--packet', required=True)

    args = parser.parse_args(argv)
    if args.command == 'init':
        res = PersonalVaultChain(args.home, args.network).init(args.nns_maturity_height)
    elif args.command == 'status':
        res = PersonalVaultChain(args.home).status()
    elif args.command == 'export-anchor':
        res = PersonalVaultChain(args.home).export_anchor(args.out)
    elif args.command == 'import-anchor':
        res = PersonalVaultChain(args.home).import_anchor(args.anchor)
    elif args.command == 'import-seal':
        res = PersonalVaultChain(args.home).import_seal_packet(args.packet)
    else:
        raise ValueError(args.command)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
