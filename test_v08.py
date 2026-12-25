import base64
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import attest
import elephant
import explorer
import identity
import install_zsa
import mcp
import swarmholler


class AttestationPerTargetTest(unittest.TestCase):
    def test_different_targets_do_not_falsely_cross_verify(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            obs1 = os.urandom(32)
            obs2 = os.urandom(32)
            subj = identity.security.sign({}, os.urandom(32), attest.DOMAIN)['public_key']

            env_a = attest.create_observation(
                obs1, 'SaveAnna', '1' * 64, 'a' * 40, 100, 100,
                verified=True, subject_key=subj, observed_at=2000,
            )
            env_b = attest.create_observation(
                obs2, 'SaveAnna', '2' * 64, 'b' * 40, 100, 100,
                verified=True, subject_key=subj, observed_at=2001,
            )
            attest.record(d, env_a, now=2010)
            s = attest.record(d, env_b, now=2010)

            self.assertEqual(s['status'], 'single_witness')
            self.assertEqual(s['witness_count'], 1)
            self.assertEqual(s['distinct_observers'], 2)
            self.assertEqual(len(s['targets']), 2)
            self.assertTrue(all(t['status'] == 'single_witness' for t in s['targets']))

            # Now obs2 also attests target 1 -> cross_verified!
            env_a2 = attest.create_observation(
                obs2, 'SaveAnna', '1' * 64, 'a' * 40, 100, 100,
                verified=True, subject_key=subj, observed_at=2002,
            )
            s2 = attest.record(d, env_a2, now=2010)
            self.assertEqual(s2['status'], 'cross_verified')
            self.assertEqual(s2['witness_count'], 2)


class SwarmhollerTest(unittest.TestCase):
    def test_index_and_search(self):
        snapshot = json.loads((Path(__file__).resolve().parent / 'assets' / 'seed.json').read_bytes())
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            _, rebuilt1 = swarmholler.ensure_index(d, snapshot)
            _, rebuilt2 = swarmholler.ensure_index(d, snapshot)
            self.assertTrue(rebuilt1)
            self.assertFalse(rebuilt2)

            meta_res = swarmholler.search(d, snapshot, is_metadata=1, limit=5)
            self.assertEqual(meta_res['engine'], 'swarmholler-fts5')
            self.assertGreater(meta_res['count'], 0)
            self.assertTrue(all(r['is_metadata'] for r in meta_res['results']))

            first_word = snapshot['rows'][0][0].split()[0][:12]
            q_res = swarmholler.search(d, snapshot, query=first_word, limit=5)
            self.assertGreater(q_res['count'], 0)


class ElephantTest(unittest.TestCase):
    def test_defaults_and_save(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            st = elephant.status(d)
            self.assertTrue(st['enabled'])
            self.assertEqual(st['budget_bytes'], 0)
            st_off = elephant.save_config(d, {'enabled': False})
            self.assertFalse(st_off['enabled'])
            self.assertFalse(st_off['can_accept_shards'])

            st2 = elephant.save_config(d, {'enabled': True, 'budget_bytes': 1024 * 1024, 'min_free_bytes': 0})
            self.assertTrue(st2['enabled'])
            self.assertEqual(st2['budget_bytes'], 1024 * 1024)
            self.assertTrue(st2['can_accept_shards'])

            with self.assertRaises(ValueError):
                elephant.validate({'unknown': 1})


class ExplorerTest(unittest.TestCase):
    def test_explorer_summary_and_catalog_decode(self):
        with tempfile.TemporaryDirectory() as td:
            corium = Path(td) / 'corium'
            db_path = corium / 'var/lib/corix/networks/SaveAnna/blockchain/chain.db'
            db_path.parent.mkdir(parents=True, exist_ok=True)
            tx_hash = 'c' * 64
            catalog_info = {
                'schema': 'zhicang.catalog.v1',
                'chain': 'SaveAnna',
                'time': '2026-12-24T12:00:00Z',
                'records': 10,
                'critical': 2,
                'size': 500,
                'sha256': 'd' * 64,
                'btih': 'e' * 40,
            }
            data_json = json.dumps({'data_base64': base64.b64encode(json.dumps(catalog_info).encode()).decode()})
            with sqlite3.connect(str(db_path)) as c:
                c.execute('CREATE TABLE blocks (height INTEGER PRIMARY KEY, hash TEXT, previous_hash TEXT, timestamp INTEGER, validator TEXT, total_weight REAL, transactions TEXT)')
                c.execute('CREATE TABLE transactions (hash TEXT PRIMARY KEY, type TEXT, timestamp INTEGER, block_height INTEGER, data TEXT, public_key TEXT)')
                c.execute('CREATE TABLE validators (id TEXT PRIMARY KEY, status TEXT)')
                c.execute('INSERT INTO validators VALUES (?, ?)', ('v1', 'active'))
                c.execute('INSERT INTO blocks VALUES (0, ?, ?, 1000, ?, 1.0, ?)', ('0' * 64, '', 'v1', '[]'))
                c.execute('INSERT INTO blocks VALUES (1, ?, ?, 1010, ?, 1.0, ?)', ('1' * 64, '0' * 64, 'v1', json.dumps([tx_hash])))
                c.execute('INSERT INTO transactions VALUES (?, ?, 1009, 1, ?, ?)', (tx_hash, 'ziokt_content', data_json, 'pub123'))
            c.close()

            with patch.dict(os.environ, {'ZC_CORIUM_ROOT': str(corium), 'ZC_CHAIN': 'SaveAnna'}):
                chains = explorer.query(td, '/api/explorer/chains')
                self.assertEqual(chains['default_chain'], 'SaveAnna')
                self.assertIn('SaveAnna', chains['chains'])

                summary = explorer.query(td, '/api/explorer/summary')
                self.assertEqual(summary['network_id'], 'SaveAnna')
                self.assertEqual(summary['tip_height'], 1)

                tx_view = explorer.query(td, f'/api/explorer/transaction/{tx_hash}')
                self.assertEqual(tx_view['catalog_commitment']['records'], 10)
                self.assertEqual(tx_view['catalog_commitment']['btih'], 'e' * 40)


class VersionAndMeshTest(unittest.TestCase):
    def test_versions_aligned(self):
        self.assertEqual(identity.VERSION, install_zsa.VERSION)
        init = mcp.respond({'method': 'initialize', 'params': {}})
        self.assertEqual(init['serverInfo']['version'], identity.VERSION)
        tools = {t['name'] for t in mcp.respond({'method': 'tools/list'})['tools']}
        self.assertIn('swarmholler', tools)
        self.assertIn('elephant', tools)

    def test_mesh_publishers_and_history_limit(self):
        import importlib
        with tempfile.TemporaryDirectory() as td:
            with patch.dict(os.environ, {'ZC_DATA': td, 'ZC_PUBLISHERS': 'keyA, keyB', 'ZC_HISTORY_SEEDS': '3'}):
                mesh = importlib.import_module('mesh')
                self.assertEqual(mesh.publishers(), ['keyA', 'keyB'])
                self.assertEqual(mesh.history_limit(), 3)


if __name__ == '__main__':
    unittest.main()
