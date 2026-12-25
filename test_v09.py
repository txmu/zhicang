import base64
import hashlib
import importlib
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import elephant
import identity
import install_zsa
import mcp


class V09Test(unittest.TestCase):
    def test_mcp_swarmholler_supports_search_args(self):
        init = mcp.respond({'method': 'initialize', 'params': {}})
        self.assertEqual(init['serverInfo']['version'], identity.VERSION)
        self.assertEqual(identity.VERSION, install_zsa.VERSION)
        tools = {t['name']: t for t in mcp.respond({'method': 'tools/list'})['tools']}
        props = tools['swarmholler']['inputSchema']['properties']
        for k in ('q', 'source', 'level', 'is_metadata', 'limit', 'offset'):
            self.assertIn(k, props)

    def test_elephant_check_allocation(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            elephant.save_config(d, {'enabled': False})
            ok, reason, _ = elephant.check_allocation(d, 1024)
            self.assertFalse(ok)
            self.assertEqual(reason, 'elephant_disabled')

            elephant.save_config(d, {'enabled': True, 'budget_bytes': 1024 * 1024, 'min_free_bytes': 0})
            ok2, reason2, _ = elephant.check_allocation(d, 512)
            self.assertTrue(ok2)
            self.assertEqual(reason2, 'ok')

            ok3, reason3, _ = elephant.check_allocation(d, 2 * 1024 * 1024)
            self.assertFalse(ok3)
            self.assertEqual(reason3, 'exceeds_effective_budget')

    def test_mesh_revoked_publishers_and_history_persistence(self):
        with tempfile.TemporaryDirectory() as td:
            revoked_fp = hashlib.sha256(b'keyB').hexdigest()
            with patch.dict(os.environ, {
                'ZC_DATA': td,
                'ZC_PUBLISHERS': 'keyA,keyB,keyC',
                'ZC_REVOKED_PUBLISHERS': f'keyC,{revoked_fp}',
            }):
                mesh = importlib.import_module('mesh')
                mesh = importlib.reload(mesh)
                self.assertEqual(mesh.active_publishers(), ['keyA'])

                sample = [{'btih': 'a' * 40, 'sha256': 'b' * 64, 'height': 1}]
                mesh.save_history(sample)
                self.assertEqual(mesh.load_history(), sample)

                # Test recent() against a temporary chain.db
                db = mesh.folder / 'blockchain' / 'chain.db'
                db.parent.mkdir(parents=True, exist_ok=True)
                t1, t2 = '1' * 64, '2' * 64
                def make_tx(idx):
                    info = {
                        'schema': 'zhicang.catalog.v1',
                        'chain': 'SaveAnna',
                        'time': f'2026-12-25T00:0{idx}:00Z',
                        'records': idx,
                        'critical': 1,
                        'size': 100,
                        'sha256': (str(idx) * 64)[:64],
                        'btih': (str(idx) * 40)[:40],
                    }
                    return json.dumps({'data_base64': base64.b64encode(json.dumps(info).encode()).decode()})
                with sqlite3.connect(str(db)) as c:
                    c.execute('CREATE TABLE blocks (height INTEGER PRIMARY KEY, hash TEXT, previous_hash TEXT, timestamp INTEGER, validator TEXT, total_weight REAL, transactions TEXT)')
                    c.execute('CREATE TABLE transactions (hash TEXT PRIMARY KEY, type TEXT, timestamp INTEGER, block_height INTEGER, data TEXT, public_key TEXT)')
                    c.execute('INSERT INTO blocks VALUES (1, ?, ?, 1001, ?, 1.0, ?)', ('a' * 64, '0' * 64, 'v1', json.dumps([t1])))
                    c.execute('INSERT INTO blocks VALUES (2, ?, ?, 1002, ?, 1.0, ?)', ('b' * 64, 'a' * 64, 'v1', json.dumps([t2])))
                    c.execute('INSERT INTO transactions VALUES (?, ?, 1001, 1, ?, ?)', (t1, 'ziokt_content', make_tx(1), 'keyA'))
                    c.execute('INSERT INTO transactions VALUES (?, ?, 1002, 2, ?, ?)', (t2, 'ziokt_content', make_tx(2), 'keyB'))
                c.close()
                rows = mesh.recent(limit=5)
                # keyB is revoked, so only keyA's tx should appear!
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]['tx'], t1)


if __name__ == '__main__':
    unittest.main()
