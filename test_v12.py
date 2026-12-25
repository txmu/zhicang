"""Comprehensive unit & integration tests for Zhicang v1.2.0:
- Fail-closed anonymity routing (Tor / I2P / SOCKS5 remote-DNS)
- Federated M-of-N decentralized governance & key rotation
- Cross-platform native Python SaveAnna blockchain & full Ziokt instance
- Default-ON Elephant + GF(2^8) Cauchy Reed-Solomon RS(4, 2) self-healing cold redundancy
- Universal mass-market migrator (Folder/EPUB, Calibre, Zotero, qBittorrent, BagIt, OPDS, Instance Bundle)
"""
import contextlib
import hashlib
import io
import itertools
import json
import os
import socket
import sqlite3
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import bt_policy
import chain_node
import elephant
import erasure
import explorer
import governance
import identity
import library
import mcp
import migrator
import platform_compat
import preservation
import privacy
import ziokt_instance


class PrivacyRoutingTests(unittest.TestCase):
    def test_defaults_fail_closed_and_block_clearnet(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            d = Path(td)
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop('ZC_ALLOW_CLEARNET', None)
                os.environ.pop('ZC_PRIVACY_MODE', None)
                cfg = privacy.load(d)
                self.assertEqual(cfg['mode'], 'ziokt_multihop')
                self.assertFalse(cfg['allow_clearnet_fallback'])
                self.assertTrue(cfg['force_anonymous_bt'])
                self.assertTrue(cfg['remote_dns_only'])

                no_proxy = {
                    'tor_socks_ready': False, 'tor_socks_port_detected': 0,
                    'tor_control_ready': False, 'i2p_sam_ready': False,
                    'i2p_http_ready': False, 'custom_socks5_ready': False,
                    'ziokt_modules': {}, 'installed_daemons': {},
                }
                route = privacy.effective_route(cfg, data_dir=d, probed=no_proxy)
                self.assertTrue(route['blocked'])
                self.assertEqual(route['transport'], 'blocked')

                with self.assertRaises(privacy.PrivacyBlockedError):
                    privacy.fetch_url('https://example.com/test', data_dir=d, cfg=cfg, probed=no_proxy)

                bt_cfg, bt_route = privacy.apply_bt_privacy(
                    bt_policy.session_settings(bt_policy.DEFAULTS),
                    cfg=cfg, data_dir=d, listen_port=48856, probed=no_proxy,
                )
                self.assertTrue(bt_route['blocked'])
                self.assertTrue(bt_cfg['anonymous_mode'])
                self.assertFalse(bt_cfg['enable_dht'])
                self.assertEqual(bt_cfg['listen_interfaces'], '127.0.0.1:48856')

    def test_tor_and_i2p_bt_settings_and_socks5_remote_dns(self):
        # Verify Tor SOCKS5 libtorrent hardening
        tor_probed = {
            'tor_socks_ready': True, 'tor_socks_port_detected': 9050,
            'tor_control_ready': False, 'i2p_sam_ready': False,
            'i2p_http_ready': False, 'custom_socks5_ready': False,
        }
        cfg = privacy.validate({'mode': 'tor_strict'})
        bt_cfg, route = privacy.apply_bt_privacy(
            bt_policy.session_settings(bt_policy.DEFAULTS),
            cfg=cfg, listen_port=48856, probed=tor_probed,
        )
        self.assertFalse(route['blocked'])
        self.assertEqual(route['transport'], 'tor_socks5')
        self.assertEqual(bt_cfg['proxy_type'], 2)
        self.assertEqual(bt_cfg['proxy_port'], 9050)
        self.assertTrue(bt_cfg['proxy_hostnames'])
        self.assertTrue(bt_cfg['anonymous_mode'])
        self.assertFalse(bt_cfg['enable_dht'])
        self.assertFalse(bt_cfg['enable_upnp'])

        # Verify pure-Python RFC 1928 SOCKS5 remote-DNS handshake against a real local mock SOCKS5 server
        received = []

        def mock_socks5(srv):
            conn, _ = srv.accept()
            with conn:
                greet = conn.recv(16)
                received.append(('greet', greet))
                conn.sendall(b'\x05\x00')
                req = conn.recv(128)
                received.append(('req', req))
                conn.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50')
                conn.recv(16)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(('127.0.0.1', 0))
            srv.listen(1)
            port = srv.getsockname()[1]
            t = threading.Thread(target=mock_socks5, args=(srv,), daemon=True)
            t.start()
            s = privacy.socks5_connect('saveanna.onion', 80, '127.0.0.1', port, timeout=5)
            s.sendall(b'PING')
            s.close()
            t.join(timeout=5)
        self.assertEqual(received[0][1][:2], b'\x05\x01')
        # ATYP=0x03 (domain name resolved remotely, zero local DNS leak)
        self.assertEqual(received[1][1][3], 3)
        self.assertIn(b'saveanna.onion', received[1][1])


class GovernanceFederationTests(unittest.TestCase):
    def test_multi_publisher_quorum_and_key_rotation(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            d = Path(td)
            k1 = os.urandom(32)
            k2 = os.urandom(32)
            k3 = os.urandom(32)
            pk1 = governance.security.sign({}, k1, 'probe')['public_key']
            pk2 = governance.security.sign({}, k2, 'probe')['public_key']
            pk3 = governance.security.sign({}, k3, 'probe')['public_key']

            # Bootstrap first community Ed25519 publisher (quorum=1 initially)
            p1 = governance.create_proposal(d, 'add_publisher', target_key=pk1, label='steward-1', signer_priv_bytes=k1)
            self.assertEqual(p1['status'], 'enacted')

            # Steward-1 adds Steward-2 -> auto-raises quorum to 2!
            p2 = governance.create_proposal(d, 'add_publisher', target_key=pk2, label='steward-2', signer_priv_bytes=k1)
            self.assertEqual(p2['status'], 'enacted')
            st = governance.status(d)
            self.assertEqual(st['governance_mode'], 'federated_multi_publisher')
            self.assertEqual(st['quorum_threshold'], 2)

            # Single steward proposing Steward-3 stays pending until second steward co-signs!
            p3 = governance.create_proposal(d, 'add_publisher', target_key=pk3, label='steward-3', signer_priv_bytes=k1)
            self.assertEqual(p3['status'], 'pending')
            p3_done = governance.vote_proposal(d, p3['proposal_id'], approve=True, signer_priv_bytes=k2)
            self.assertEqual(p3_done['status'], 'enacted')
            self.assertIn(pk3, governance.active_publishers(d))

            # Rotate key3 -> new key4 (requires 2 approvals)
            k4 = os.urandom(32)
            pk4 = governance.security.sign({}, k4, 'probe')['public_key']
            pr = governance.create_proposal(d, 'rotate_key', target_key=f'{pk3}|{pk4}', label='steward-3-v2', signer_priv_bytes=k1)
            self.assertEqual(pr['status'], 'pending')
            governance.vote_proposal(d, pr['proposal_id'], approve=True, signer_priv_bytes=k2)
            pubs = governance.active_publishers(d)
            self.assertNotIn(pk3, pubs)
            self.assertIn(pk4, pubs)


class CrossPlatformChainAndZioktInstanceTests(unittest.TestCase):
    def test_native_chain_explorer_sync_and_ziokt_instance(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td1, \
             tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td2:
            d1, d2 = Path(td1).resolve(), Path(td2).resolve()
            # Clear ZC_CORIUM_ROOT override if present
            with mock.patch.dict(os.environ, {'ZC_CORIUM_ROOT': ''}, clear=False):
                os.environ.pop('ZC_CORIUM_ROOT', None)
                boot1 = ziokt_instance.bootstrap(d1)
                self.assertTrue(boot1['ziokt_instance'])
                self.assertEqual(boot1['chain']['tip_height'], 0)

                # Native Ziokt ChainExplorer reads the Python-bootstrapped DB cleanly on all 4 OSes!
                summary = explorer.query(d1, '/api/explorer/summary')
                self.assertEqual(summary['network_id'], 'SaveAnna')
                self.assertEqual(summary['tip_height'], 0)

                snap = json.loads((Path(__file__).resolve().parent / 'assets' / 'seed.json').read_bytes())
                anc = chain_node.anchor_catalog(d1, snap)
                self.assertEqual(anc['height'], 1)

                # Export blocks from node 1 and verify cryptographic import into node 2
                ziokt_instance.bootstrap(d2)
                bundle = chain_node.export_blocks(d1, from_height=0, limit=20)
                imp = chain_node.import_blocks(d2, bundle)
                self.assertEqual(imp['imported_blocks'], 1)
                self.assertEqual(imp['tip_height'], 1)

                # CBB signed bulletin + TNS peer discovery + full 12-subsystem Ziokt instance status
                msg = ziokt_instance.cbb_post(d1, 'saveanna', 'Federation sync test')
                imp_msg = ziokt_instance.cbb_import(d2, msg)
                self.assertTrue(imp_msg['imported'])
                ziokt_instance.register_tns_peer(d1, 'mirror-1', 'http://example.onion', transport='tor_onion')
                st = ziokt_instance.status(d1)
                self.assertTrue(st['standalone_ziokt_instance'])
                self.assertEqual(st['subsystems']['corium_saveanna_chain']['tip_height'], 1)
                self.assertEqual(st['subsystems']['tns_discovery']['peer_count'], 1)


class ErasureAndDefaultElephantTests(unittest.TestCase):
    def test_rs_4_2_all_15_recovery_combinations(self):
        payload = os.urandom(25731)  # Non-aligned size to verify exact padding/unpadding
        shards, _slen, orig_size = erasure.encode(payload, k=4, m=2)
        self.assertEqual(len(shards), 6)
        for combo in itertools.combinations(range(6), 4):
            subset = {i: shards[i] for i in combo}
            recovered = erasure.decode(subset, k=4, m=2, orig_size=orig_size)
            self.assertEqual(recovered, payload)

    def test_elephant_default_enabled_and_self_healing_stripes(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            d = Path(td)
            st0 = elephant.status(d)
            self.assertTrue(st0['enabled'])
            self.assertEqual(st0['rs_data_shards'], 4)
            self.assertEqual(st0['rs_parity_shards'], 2)

            # Ensure writable budget even on tight disks for deterministic CI test
            elephant.save_config(d, {'enabled': True, 'budget_bytes': 10 * 1024 * 1024, 'min_free_bytes': 0, 'stripe_bytes': 16384})
            payload = os.urandom(40000)
            manifest = elephant.store_erasure_object(d, payload, label='cold-book')
            self.assertEqual(manifest['stripe_count'], 3)

            # Simulate catastrophic loss of 2 data shards in stripe 0!
            s0 = manifest['stripes'][0]['shards']
            elephant.delete_shard(d, s0[0]['sha256'])
            elephant.delete_shard(d, s0[1]['sha256'])

            recovered, info = elephant.recover_erasure_object(d, manifest['object_sha256'], repair=True)
            self.assertEqual(recovered, payload)
            self.assertEqual(info['missing_detected'], 2)
            self.assertEqual(info['repaired_shards'], 2)

            audit = elephant.audit_and_repair_stripes(d, repair=True)
            self.assertEqual(audit['healthy'], 1)
            self.assertEqual(audit['unrecoverable'], 0)


class UniversalMigratorAndMcpV12Tests(unittest.TestCase):
    def test_folder_calibre_zotero_qb_bagit_opds_and_instance_migration(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            base = Path(td).resolve()
            data1 = base / 'node1'
            data1.mkdir(parents=True, exist_ok=True)
            lib1 = library.Library(data1)
            try:
                # 1. Folder + EPUB + HTML import
                fdir = base / 'ebooks'
                fdir.mkdir()
                (fdir / 'paper.html').write_text('<html><head><title>Open Knowledge Manifesto</title></head><body>Hello</body></html>', encoding='utf-8')
                epub = fdir / 'demo.epub'
                with zipfile.ZipFile(epub, 'w') as z:
                    z.writestr('META-INF/container.xml', '<container><rootfiles><rootfile full-path="content.opf"/></rootfiles></container>')
                    z.writestr('content.opf', '<package xmlns:dc="http://purl.org/dc/elements/1.1/"><metadata><dc:title>EPUB Sample</dc:title><dc:creator>Ada</dc:creator></metadata></package>')
                res_f = migrator.import_folder(lib1, data1, fdir)
                self.assertEqual(res_f['imported_count'], 2)

                # 2. Calibre library SQLite import
                cdir = base / 'calibre'
                (cdir / 'Author' / 'Book1').mkdir(parents=True)
                (cdir / 'Author' / 'Book1' / 'book1.txt').write_text('Calibre content body', encoding='utf-8')
                with contextlib.closing(sqlite3.connect(str(cdir / 'metadata.db'))) as c:
                    c.execute('CREATE TABLE books (id INTEGER PRIMARY KEY, title TEXT, path TEXT)')
                    c.execute('CREATE TABLE authors (id INTEGER PRIMARY KEY, name TEXT)')
                    c.execute('CREATE TABLE books_authors_link (book INTEGER, author INTEGER)')
                    c.execute('CREATE TABLE data (book INTEGER, format TEXT, name TEXT)')
                    c.execute("INSERT INTO books VALUES (1, 'Calibre Classics', 'Author/Book1')")
                    c.execute("INSERT INTO authors VALUES (1, 'Grace Hopper')")
                    c.execute('INSERT INTO books_authors_link VALUES (1, 1)')
                    c.execute("INSERT INTO data VALUES (1, 'TXT', 'book1')")
                    c.commit()
                res_c = migrator.import_calibre(lib1, data1, cdir)
                self.assertEqual(res_c['imported_count'], 1)

                # 3. Zotero SQLite + storage import
                zdir = base / 'zotero'
                (zdir / 'storage' / 'ABCD1234').mkdir(parents=True)
                (zdir / 'storage' / 'ABCD1234' / 'paper.pdf').write_bytes(b'%PDF-1.4 Zotero sample')
                with contextlib.closing(sqlite3.connect(str(zdir / 'zotero.sqlite'))) as c:
                    c.execute('CREATE TABLE items (itemID INTEGER PRIMARY KEY, key TEXT)')
                    c.execute('CREATE TABLE itemAttachments (itemID INTEGER, parentItemID INTEGER, path TEXT)')
                    c.execute('CREATE TABLE fields (fieldID INTEGER PRIMARY KEY, fieldName TEXT)')
                    c.execute('CREATE TABLE itemDataValues (valueID INTEGER PRIMARY KEY, value TEXT)')
                    c.execute('CREATE TABLE itemData (itemID INTEGER, fieldID INTEGER, valueID INTEGER)')
                    c.execute("INSERT INTO items VALUES (1, 'ABCD1234')")
                    c.execute("INSERT INTO itemAttachments VALUES (1, NULL, 'storage:paper.pdf')")
                    c.execute("INSERT INTO fields VALUES (1, 'title')")
                    c.execute("INSERT INTO itemDataValues VALUES (1, 'Zotero Research Paper')")
                    c.execute('INSERT INTO itemData VALUES (1, 1, 1)')
                    c.commit()
                res_z = migrator.import_zotero(lib1, data1, zdir)
                self.assertEqual(res_z['imported_count'], 1)

                # 4. qBittorrent .torrent pure-Python bencode scanner
                qbdir = base / 'BT_backup'
                qbdir.mkdir()
                (qbdir / 'sample.torrent').write_bytes(b'd8:announce24:http://tracker.local/ann4:infod6:lengthi1024e4:name10:sample.txt12:piece lengthi16384e6:pieces20:01234567890123456789ee')
                res_qb = migrator.scan_qbittorrent_torrents(qbdir)
                self.assertEqual(res_qb['count'], 1)
                self.assertEqual(res_qb['torrents'][0]['name'], 'sample.txt')
                self.assertEqual(len(res_qb['torrents'][0]['btih']), 40)

                # 5. BagIt export -> BagIt round-trip import
                first_id = res_f['items'][0]['id']
                bag_raw, _ = preservation.export_bagit_zip(lib1, first_id, version=identity.VERSION)
                bag_path = base / 'roundtrip-bag.zip'
                bag_path.write_bytes(bag_raw)
                res_bag = migrator.import_bagit(lib1, data1, bag_path)
                self.assertEqual(res_bag['imported_count'], 1)

                # 6. OPDS 1.2 feed parser
                snap = json.loads((Path(__file__).resolve().parent / 'assets' / 'seed.json').read_bytes())
                opds_xml = preservation.render_opds(snap, 'http://127.0.0.1:8791', page_size=5)
                parsed_opds = migrator.parse_opds_feed(opds_xml)
                self.assertEqual(parsed_opds['count'], 5)

                # 7. Export Calibre OPF + BibTeX + Full Cross-Platform Instance Migration Bundle
                cal_out = base / 'calibre_out'
                res_ce = migrator.export_calibre_dir(lib1, cal_out)
                self.assertGreaterEqual(res_ce['exported_count'], 4)
                bib = migrator.export_bibtex(lib1)
                self.assertIn('@misc{zhicang_', bib)

                bundle_zip = base / 'node1.zcmigrate.zip'
                exp = migrator.export_instance_bundle(data1, lib1, dest_zip=bundle_zip)
                self.assertGreaterEqual(exp['books_count'], 4)
                with zipfile.ZipFile(bundle_zip, 'r') as z:
                    names = z.namelist()
                    self.assertFalse(any('admin.key' in n or 'instance.key' in n for n in names))

                data2 = base / 'node2'
                data2.mkdir(parents=True, exist_ok=True)
                lib2 = library.Library(data2)
                try:
                    imp_b = migrator.import_instance_bundle(data2, lib2, bundle_zip)
                    self.assertEqual(imp_b['restored_books'], exp['books_count'])
                finally:
                    lib2.db.close(); lib2.files.close(); lib2.fabric.close()
            finally:
                lib1.db.close(); lib1.files.close(); lib1.fabric.close()

    def test_v12_mcp_tools_and_platform_symmetry(self):
        init = mcp.respond({'method': 'initialize', 'params': {}})
        self.assertEqual(init['serverInfo']['version'], identity.VERSION)
        tools = {t['name'] for t in mcp.respond({'method': 'tools/list'})['tools']}
        self.assertGreaterEqual(len(tools), 20)
        for name in ('privacy', 'governance', 'ziokt-instance', 'ecosystem', 'platform', 'elephant'):
            self.assertIn(name, tools)
        caps = platform_compat.capabilities(Path(__file__).resolve().parent)
        for feat in ('ziokt_full_instance', 'python_native_chain', 'federated_governance', 'privacy_tor_i2p_socks5', 'elephant_erasure_rs', 'universal_migrator'):
            self.assertTrue(caps['features'][feat], f'missing symmetric feature {feat}')


if __name__ == '__main__':
    unittest.main()
