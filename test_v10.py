import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import attest
import elephant
import explorer
import identity
import install_zsa
import library
import mcp
import preservation
import swarmholler


class PreservationV10Test(unittest.TestCase):
    def test_bagit_export_verify_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as td:
            lib = library.Library(Path(td))
            try:
                book_id = lib.all('select id from books limit 1')[0]['id']
                raw_zip, filename = preservation.export_bagit_zip(lib, book_id, version=identity.VERSION)
                self.assertTrue(filename.startswith('zhicang-bag-'))
                result = preservation.verify_bagit_zip(raw_zip)
                self.assertTrue(result['valid'])
                self.assertEqual(result['standard'], 'RFC-8493-BagIt-1.0')
                self.assertEqual(result['payload_files'], 1)

                # Tamper with payload inside BagIt ZIP -> must be rejected
                import io, zipfile
                tampered = io.BytesIO()
                with zipfile.ZipFile(io.BytesIO(raw_zip), 'r') as src, zipfile.ZipFile(tampered, 'w') as dst:
                    for info in src.infolist():
                        data = src.read(info.filename)
                        if '/data/' in info.filename:
                            data = data + b'X'
                        dst.writestr(info, data)
                with self.assertRaises(ValueError):
                    preservation.verify_bagit_zip(tampered.getvalue())
            finally:
                lib.fabric.close()
                lib.db.close()

    def test_scrub_generates_signed_report(self):
        with tempfile.TemporaryDirectory() as td:
            lib = library.Library(Path(td))
            try:
                (lib.dir / 'instance.key').write_bytes(os.urandom(32))
                report = preservation.scrub(lib, repair=True)
                self.assertGreaterEqual(report['total'], 1)
                self.assertEqual(report['damaged'], 0)
                self.assertIsNotNone(report['receipt'])
                verified = identity.security.verify(
                    report['receipt'],
                    report['receipt']['public_key'],
                    preservation.SCRUB_DOMAIN,
                )
                self.assertEqual(verified['ok'], report['ok'])
                self.assertEqual(preservation.last_scrub(lib.dir)['ok'], report['ok'])
                pub_sum = preservation.public_scrub_summary(lib.dir)
                self.assertNotIn('items', pub_sum)
                self.assertNotIn('receipt', pub_sum)
                self.assertTrue(pub_sum['signed'])
            finally:
                lib.fabric.close()
                lib.db.close()

    def test_opds_and_prometheus_metrics(self):
        snapshot = json.loads((Path(__file__).resolve().parent / 'assets' / 'seed.json').read_bytes())
        xml_bytes = preservation.render_opds(snapshot, 'http://127.0.0.1:8791', is_metadata=1, page=0, page_size=5)
        xml_text = xml_bytes.decode('utf-8')
        self.assertIn('http://opds-spec.org/2010/catalog', xml_text)
        self.assertIn('<entry>', xml_text)

        metrics = preservation.render_metrics(
            snapshot=snapshot,
            mesh={'chain': 'SaveAnna', 'height': 10, 'dht': 99, 'history_seeding': 5, 'uploaded': 1234},
            attest_summary={'witness_count': 2, 'distinct_observers': 2},
            elephant_status={'enabled': True, 'used_bytes': 100, 'effective_budget_bytes': 1000, 'shard_count': 1},
            free_bytes=3_000_000_000,
            version=identity.VERSION,
        ).decode('utf-8')
        self.assertIn(f'zhicang_info{{version="{identity.VERSION}"}} 1', metrics)
        self.assertIn('zhicang_chain_height{chain="SaveAnna"} 10', metrics)
        self.assertIn('zhicang_elephant_shards 1', metrics)


class ElephantShardsAndChallengeTest(unittest.TestCase):
    def test_elephant_shard_lifecycle(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            payload = b'zhicang-v1.0-distributed-knowledge-shard-content' * 20
            # Disabled by default -> put must fail
            elephant.save_config(d, {'enabled': False})
            with self.assertRaises(ValueError):
                elephant.put_shard(d, payload)

            elephant.save_config(d, {'enabled': True, 'budget_bytes': 1024 * 1024, 'min_free_bytes': 0})
            res = elephant.put_shard(d, payload)
            self.assertFalse(res['deduplicated'])
            res2 = elephant.put_shard(d, payload)
            self.assertTrue(res2['deduplicated'])

            self.assertEqual(elephant.get_shard(d, res['sha256']), payload)
            ver = elephant.verify_shard(d, res['sha256'], offset=10, length=32)
            self.assertTrue(ver['verified'])
            self.assertEqual(ver['slice_length'], 32)
            self.assertEqual(len(elephant.list_shards(d)), 1)
            self.assertEqual(elephant.status(d)['shard_count'], 1)

            deleted = elephant.delete_shard(d, res['sha256'])
            self.assertTrue(deleted['deleted'])
            self.assertEqual(elephant.status(d)['shard_count'], 0)

    def test_challenge_response_storage_proof(self):
        data = b'SaveAnna canonical catalog bytes for proof of retrievability test!' * 50
        import hashlib
        sha = hashlib.sha256(data).hexdigest()
        k_chal = os.urandom(32)
        k_resp = os.urandom(32)

        ch = attest.create_challenge(k_chal, 'SaveAnna', sha, 128, 256, issued_at=5000, ttl=300)
        resp = attest.answer_challenge(k_resp, ch, data, now=5010)
        ok = attest.verify_challenge_response(ch, resp, data, now=5020)
        self.assertTrue(ok['verified'])
        self.assertEqual(ok['byte_offset'], 128)
        self.assertEqual(ok['byte_length'], 256)

        # Self-challenge must be rejected
        self_resp = attest.answer_challenge(k_chal, ch, data, now=5010)
        with self.assertRaises(ValueError):
            attest.verify_challenge_response(ch, self_resp, data, now=5020)

        # Wrong data bytes must fail verification
        with self.assertRaises(ValueError):
            attest.verify_challenge_response(ch, resp, b'x' * len(data), now=5020)


class SwarmhollerAndMcpV10Test(unittest.TestCase):
    def test_swarmholler_range_and_sort(self):
        snapshot = json.loads((Path(__file__).resolve().parent / 'assets' / 'seed.json').read_bytes())
        with tempfile.TemporaryDirectory() as td:
            res = swarmholler.search(Path(td), snapshot, max_gb=5.0, sort='size_desc', limit=10)
            self.assertGreater(res['count'], 0)
            sizes = [r['size_gb'] for r in res['results']]
            self.assertTrue(all(x <= 5.0 for x in sizes))
            self.assertEqual(sizes, sorted(sizes, reverse=True))

    def test_v10_version_and_15_mcp_tools(self):
        self.assertEqual(identity.VERSION, install_zsa.VERSION)
        init = mcp.respond({'method': 'initialize', 'params': {}})
        self.assertEqual(init['serverInfo']['version'], identity.VERSION)
        tools = {t['name'] for t in mcp.respond({'method': 'tools/list'})['tools']}
        self.assertGreaterEqual(len(tools), 15)
        for name in ('explorer', 'preservation', 'metrics', 'swarmholler', 'elephant', 'platform'):
            self.assertIn(name, tools)


if __name__ == '__main__':
    unittest.main()
