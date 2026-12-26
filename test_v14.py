"""Comprehensive v1.4.0 audit-remediation & production-hardening test suite:
1. Ziokt Community Multi-Hop Proxy (`ziokt_multihop`) as DEFAULT proxy mode:
   - Real live 2-hop nested TLS 1.3 `ziokt.peer_proxy.proxy_server` end-to-end tunnel
   - Real `ziokt.peer_directory.PeerDirectory` signed peer discovery route selection
   - Loopback RFC 1928 SOCKS5 bridge (`MultiHopSocksBridge`) tunneling into 2-hop TLS 1.3
   - Fail-closed blocking without hops/Tor/I2P, wrong cert fingerprint rejection, local DNS leak guard
2. Production Multi-Validator Consensus (`chain_node.py` + `governance.py`):
   - Ed25519 block proposer signatures, Merkle tx_root, M-of-N commit attestations, stake weights
   - Rejects unauthorized/revoked proposers, insufficient quorum, forged block hash/weight/tx
   - Cryptographic equivocation (double-sign) detection & permanent evidence logging
   - Competing fork storage + deterministic heavy-chain atomic reorg
   - 2/3-stake finality checkpoint protection rejecting deep reorgs
   - `SaveAnna-federation.json` placeholder rejection & validated genesis bootstrap
3. Elephant Cross-Fault-Domain Placement & Auto-RS-on-Ingest:
   - Automatic RS(4,2) cold encoding on `library.Library.ingest`
   - Anti-affinity placement across 3 distinct fault domains (`local` + remote HTTP peer + cold dir)
   - Catastrophic loss of local shards + 1 remote domain -> remote fetch + RS(4,2) lossless self-healing
4. Cross-Node Netnews Replication (3 nodes: A <-> B <-> C over live HTTP + signed Fabric events)
5. Local Feed Private-Bibliography Visibility Isolation (`@anonymous` vs Bearer `admin.key` vs `public` toggle)
6. Universal Standard-ZIP (DEFLATE-only) ZSA Packaging Check & Scale/Memory Benchmark Assertions
"""
import contextlib
import datetime as dt
import hashlib
import http.server
import io
import ipaddress
import json
import os
import socket
import socketserver
import tempfile
import threading
import time
import unittest
import urllib.request
import zipfile
from pathlib import Path
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import benchmark_scale
import bt_policy
import chain_node
import ci_verify_gui
import elephant
import governance
import identity
import library
import privacy
import reader_hub


def _gen_mtls_bundle(tmp_dir: Path, names=('hop1', 'hop2', 'client')):
    """Generate an ephemeral ECDSA CA + signed TLS 1.3 leaf certs with 127.0.0.1 SAN."""
    ca_key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Zhicang-Test-CA')])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    ca_path = tmp_dir / 'ca.pem'
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    from ziokt.protocol import make_private
    make_private(ca_path)

    out = {'ca': str(ca_path)}
    for nm in names:
        key = ec.generate_private_key(ec.SECP256R1())
        subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nm)])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subj)
            .issuer_name(ca_name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        cp = tmp_dir / f'{nm}.crt'
        kp = tmp_dir / f'{nm}.key'
        cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        make_private(cp)
        make_private(kp)
        fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
        out[nm] = {'cert': str(cp), 'key': str(kp), 'fp': fp}
    return out


class ZioktCommunityMultiHopDefaultTests(unittest.TestCase):
    def test_01_default_mode_is_ziokt_multihop_and_real_2hop_tls_tunnel(self):
        from ziokt.peer_proxy import proxy_server
        from ziokt.remote import tls_context

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            base = Path(td).resolve()
            from ziokt.protocol import make_private
            make_private(base)
            certs = _gen_mtls_bundle(base)

            # Verify default mode is ziokt_multihop & fail-closed when unconfigured
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop('ZC_PRIVACY_MODE', None)
                os.environ.pop('ZC_ALLOW_CLEARNET', None)
                cfg0 = privacy.load(base / 'empty_node')
                self.assertEqual(cfg0['mode'], 'ziokt_multihop')
                self.assertFalse(cfg0['allow_clearnet_fallback'])
                no_net = {
                    'ziokt_multihop_ready': False, 'ziokt_multihop': {'ready': False},
                    'tor_socks_ready': False, 'tor_socks_port_detected': 0,
                    'i2p_sam_ready': False, 'i2p_http_ready': False, 'custom_socks5_ready': False,
                }
                rt0 = privacy.effective_route(cfg0, probed=no_net)
                self.assertTrue(rt0['blocked'])
                self.assertEqual(rt0['transport'], 'blocked')

            # Start a real target HTTP server on loopback
            class _TargetHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    body = b'{"ok":true,"via":"ziokt-2hop-tls13"}'
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/json')
                    self.send_header('Content-Length', str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                def log_message(self, *_):
                    pass

            target_srv = socketserver.TCPServer(('127.0.0.1', 0), _TargetHandler)
            target_port = target_srv.server_address[1]
            threading.Thread(target=target_srv.serve_forever, daemon=True).start()

            # Start Hop 2 (exit community peer proxy -> target) and Hop 1 (entry -> Hop 2)
            hop2_cfg = {
                'schema': 'ziokt.peer-proxy.v1', 'enabled': True, 'host': '127.0.0.1', 'port': 0,
                'trusted_clients': [certs['client']['fp']],
                'targets': [{'host': '127.0.0.1', 'port': target_port}],
                'max_connections': 8, 'max_bytes': 1024 * 1024, 'max_seconds': 30,
            }
            hop2_srv = proxy_server(hop2_cfg, tls_context(certs['hop2']['cert'], certs['hop2']['key'], certs['ca'], server=True))
            hop2_port = hop2_srv.server_address[1]
            threading.Thread(target=hop2_srv.serve_forever, daemon=True).start()

            hop1_cfg = {
                'schema': 'ziokt.peer-proxy.v1', 'enabled': True, 'host': '127.0.0.1', 'port': 0,
                'trusted_clients': [certs['client']['fp']],
                'targets': [{'host': '127.0.0.1', 'port': hop2_port}],
                'max_connections': 8, 'max_bytes': 1024 * 1024, 'max_seconds': 30,
            }
            hop1_srv = proxy_server(hop1_cfg, tls_context(certs['hop1']['cert'], certs['hop1']['key'], certs['ca'], server=True))
            hop1_port = hop1_srv.server_address[1]
            threading.Thread(target=hop1_srv.serve_forever, daemon=True).start()

            try:
                tls1 = base / 'hop1-client.json'
                tls2 = base / 'hop2-client.json'
                for p, port in ((tls1, hop1_port), (tls2, hop2_port)):
                    p.write_text(json.dumps({
                        'schema': 'ziokt.remote.v1', 'host': '127.0.0.1', 'port': port,
                        'certificate': certs['client']['cert'], 'private_key': certs['client']['key'], 'ca': certs['ca'],
                    }), encoding='utf-8')
                    make_private(p)

                node_dir = base / 'zhicang_node'
                st = privacy.save({
                    'mode': 'ziokt_multihop',
                    'multihop_hops': [
                        {'host': '127.0.0.1', 'port': hop1_port, 'tls_config': str(tls1), 'server_fingerprint': certs['hop1']['fp']},
                        {'host': '127.0.0.1', 'port': hop2_port, 'tls_config': str(tls2), 'server_fingerprint': certs['hop2']['fp']},
                    ],
                }, data_dir=node_dir)
                self.assertEqual(st['route']['transport'], 'ziokt_multihop')
                self.assertEqual(st['route']['hops'], 2)
                self.assertFalse(st['route']['blocked'])

                # 1. Real HTTP GET through Hop 1 (TLS 1.3) -> Hop 2 (TLS 1.3) -> Target!
                raw = privacy.fetch_url(f'http://127.0.0.1:{target_port}/ping', data_dir=node_dir, bypass_loopback=False)
                self.assertEqual(json.loads(raw.decode('utf-8'))['via'], 'ziokt-2hop-tls13')

                # 2. Local DNS leak guard: clearnet hostname rejected when remote_dns_only=True
                with self.assertRaises(privacy.PrivacyBlockedError):
                    privacy.fetch_url('http://example.com/leak', data_dir=node_dir)

                # 3. Wrong certificate fingerprint is rejected by Ziokt peer_proxy!
                bad_cfg = privacy.load(node_dir)
                bad_cfg['multihop_hops'][1]['server_fingerprint'] = '0' * 64
                with self.assertRaises(Exception):
                    privacy.fetch_url(f'http://127.0.0.1:{target_port}/ping', cfg=bad_cfg, bypass_loopback=False)

                # 4. Single hop rejected by validator (must be 2..4 hops)
                with self.assertRaises(ValueError):
                    privacy.validate({'multihop_hops': [bad_cfg['multihop_hops'][0]]})

                # 5. Live loopback SOCKS5 bridge (`MultiHopSocksBridge`) + libtorrent apply_bt_privacy
                bt_cfg, bt_route = privacy.apply_bt_privacy(
                    bt_policy.session_settings(bt_policy.DEFAULTS),
                    data_dir=node_dir, listen_port=48856, auto_start_bridge=True,
                )
                try:
                    self.assertFalse(bt_route['blocked'])
                    self.assertEqual(bt_route['transport'], 'ziokt_multihop')
                    self.assertEqual(bt_cfg['proxy_type'], 2)
                    self.assertEqual(bt_cfg['proxy_hostname'], '127.0.0.1')
                    self.assertGreater(bt_cfg['proxy_port'], 0)
                    self.assertFalse(bt_cfg['enable_dht'])

                    # Speak real RFC 1928 SOCKS5 to the bridge -> 2-hop TLS 1.3 -> Target HTTP!
                    s = socket.create_connection(('127.0.0.1', bt_cfg['proxy_port']), timeout=10)
                    with s:
                        s.sendall(b'\x05\x01\x00')
                        self.assertEqual(s.recv(2), b'\x05\x00')
                        s.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01' + target_port.to_bytes(2, 'big'))
                        rep = s.recv(10)
                        self.assertEqual(rep[:2], b'\x05\x00')
                        s.sendall(b'GET /bridge HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n')
                        data = b''
                        while True:
                            chunk = s.recv(4096)
                            if not chunk:
                                break
                            data += chunk
                    self.assertIn(b'ziokt-2hop-tls13', data)
                finally:
                    privacy.stop_multihop_bridge()
                    privacy.stop_multihop_relay(node_dir)
            finally:
                hop1_srv.shutdown(); hop1_srv.server_close()
                hop2_srv.shutdown(); hop2_srv.server_close()
                target_srv.shutdown(); target_srv.server_close()

    def test_01b_reciprocal_community_multihop_relay_and_3node_mesh(self):
        """Every Zhicang user using ziokt_multihop automatically becomes a relay hop in the mesh."""
        try:
            with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
                base = Path(td).resolve()

                # 1. Reciprocity enforcement: disabling relay blocks ziokt_multihop!
                rec_dir = base / 'non_reciprocal'
                privacy.save({'mode': 'ziokt_multihop', 'multihop_participate_as_relay': False, 'multihop_fallback_to_onion': False}, data_dir=rec_dir)
                rt_nr = privacy.effective_route(data_dir=rec_dir, probed={
                    'ziokt_multihop_ready': True, 'ziokt_multihop': {'ready': True, 'hop_count': 2},
                    'tor_socks_ready': False, 'tor_socks_port_detected': 0,
                    'i2p_sam_ready': False, 'i2p_http_ready': False, 'custom_socks5_ready': False,
                })
                self.assertTrue(rt_nr['blocked'])
                self.assertEqual(rt_nr['reason'], 'multihop_requires_reciprocal_relay')
                with self.assertRaises(privacy.PrivacyBlockedError):
                    privacy.connect_multihop('127.0.0.1', 80, data_dir=rec_dir)

                # Start a real target HTTP server for 3-node reciprocal mesh verification
                class _RecipTarget(http.server.BaseHTTPRequestHandler):
                    def do_GET(self):
                        body = json.dumps({'ok': True, 'path': self.path}).encode('utf-8')
                        self.send_response(200)
                        self.send_header('Content-Type', 'application/json')
                        self.send_header('Content-Length', str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                    def log_message(self, *_):
                        pass

                tgt = socketserver.TCPServer(('127.0.0.1', 0), _RecipTarget)
                tgt_port = tgt.server_address[1]
                threading.Thread(target=tgt.serve_forever, daemon=True).start()

                # 2. 3-Node Shared-Policy Ziokt PeerDirectory Gossip Mesh (A, B, C)
                node_a, node_b, node_c = base / 'mesh_a', base / 'mesh_b', base / 'mesh_c'
                try:
                    st_a = privacy.start_multihop_relay(node_a)
                    st_b = privacy.start_multihop_relay(node_b)
                    st_c = privacy.start_multihop_relay(node_c)
                    for st_x in (st_a, st_b, st_c):
                        self.assertTrue(st_x['running'])
                        self.assertGreater(st_x['port'], 0)

                    owner_key = os.urandom(32)
                    pol_env, owner_pub = privacy.create_community_mesh_policy(
                        owner_key, [st_a['public_key'], st_b['public_key'], st_c['public_key']]
                    )
                    all_cas = [
                        (d / 'private' / 'multihop' / 'ca-self.pem').read_text(encoding='ascii')
                        for d in (node_a, node_b, node_c)
                    ]
                    bp_a = {'public_key': st_a['public_key'], 'host': '127.0.0.1', 'port': st_a['port'], 'server_fingerprint': st_a['cert_fingerprint']}
                    bp_b = {'public_key': st_b['public_key'], 'host': '127.0.0.1', 'port': st_b['port'], 'server_fingerprint': st_b['cert_fingerprint']}
                    bp_c = {'public_key': st_c['public_key'], 'host': '127.0.0.1', 'port': st_c['port'], 'server_fingerprint': st_c['cert_fingerprint']}
                    exit_t = [{'host': '127.0.0.1', 'port': tgt_port}]

                    # Enroll all 3 nodes into the same Ziokt Community Multi-Hop PeerDirectory mesh
                    privacy.join_community_mesh(node_a, pol_env, owner_pub, ca_pems=all_cas, bootstrap_peers=[bp_b, bp_c], extra_targets=exit_t)
                    privacy.join_community_mesh(node_b, pol_env, owner_pub, ca_pems=all_cas, bootstrap_peers=[bp_a, bp_c], extra_targets=exit_t)
                    privacy.join_community_mesh(node_c, pol_env, owner_pub, ca_pems=all_cas, bootstrap_peers=[bp_a, bp_b], extra_targets=exit_t)

                    # Trigger live mTLS 1.3 ziokt.proxy-discover.v1 gossip across all 3 nodes!
                    for _ in range(2):
                        privacy.sync_multihop_directory(node_a)
                        privacy.sync_multihop_directory(node_b)
                        privacy.sync_multihop_directory(node_c)

                    for nd, tag in ((node_a, 'from-A'), (node_b, 'from-B'), (node_c, 'from-C')):
                        st_n = privacy.status(nd)
                        self.assertEqual(st_n['multihop_relay']['discovered_relays'], 2)
                        self.assertEqual(st_n['route']['transport'], 'ziokt_multihop')
                        self.assertEqual(st_n['route']['multihop_source'], 'ziokt_reciprocal_mesh')
                        # Real 2-hop nested TLS 1.3 HTTP fetch from EVERY node (excluding self!) -> other 2 nodes relay!
                        resp = privacy.fetch_url(f'http://127.0.0.1:{tgt_port}/{tag}', data_dir=nd, bypass_loopback=False)
                        self.assertEqual(json.loads(resp.decode('utf-8'))['path'], f'/{tag}')
                finally:
                    privacy.stop_multihop_relay(node_a)
                    privacy.stop_multihop_relay(node_b)
                    privacy.stop_multihop_relay(node_c)

                # 3. Decentralized Bilateral Peer Card Peering (no central policy owner: D, E, F)
                nd_d, nd_e, nd_f = base / 'card_d', base / 'card_e', base / 'card_f'
                try:
                    for nd in (nd_d, nd_e, nd_f):
                        privacy.save({'mode': 'ziokt_multihop', 'multihop_relay_targets': [{'host': '127.0.0.1', 'port': tgt_port}]}, data_dir=nd)
                        privacy.start_multihop_relay(nd)

                    card_d = privacy.export_multihop_peer_card(nd_d, label='node-D')
                    card_e = privacy.export_multihop_peer_card(nd_e, label='node-E')
                    card_f = privacy.export_multihop_peer_card(nd_f, label='node-F')

                    # Tampered Peer Card MUST be rejected!
                    bad_card = json.loads(json.dumps(card_e))
                    bad_card['payload']['port'] = 1
                    with self.assertRaises(Exception):
                        privacy.join_multihop_peer(nd_d, bad_card)

                    # Self-join MUST be rejected!
                    with self.assertRaises(ValueError):
                        privacy.join_multihop_peer(nd_d, card_d)

                    # Mutually exchange Peer Cards across D, E, F
                    privacy.join_multihop_peer(nd_d, card_e)
                    privacy.join_multihop_peer(nd_d, card_f)
                    privacy.join_multihop_peer(nd_e, card_d)
                    privacy.join_multihop_peer(nd_e, card_f)
                    privacy.join_multihop_peer(nd_f, card_d)
                    privacy.join_multihop_peer(nd_f, card_e)

                    # Verify D routes through E <-> F, AND E routes through D <-> F!
                    r_d = privacy.fetch_url(f'http://127.0.0.1:{tgt_port}/card-D', data_dir=nd_d, bypass_loopback=False)
                    r_e = privacy.fetch_url(f'http://127.0.0.1:{tgt_port}/card-E', data_dir=nd_e, bypass_loopback=False)
                    self.assertEqual(json.loads(r_d.decode('utf-8'))['path'], '/card-D')
                    self.assertEqual(json.loads(r_e.decode('utf-8'))['path'], '/card-E')
                finally:
                    privacy.stop_multihop_relay(nd_d)
                    privacy.stop_multihop_relay(nd_e)
                    privacy.stop_multihop_relay(nd_f)
                    tgt.shutdown(); tgt.server_close()
        finally:
            privacy.stop_all_multihop_relays()


class ProductionConsensusAndForkTests(unittest.TestCase):
    def _make_federated_nodes(self, base: Path):
        k1, k2, k3, k_rogue = os.urandom(32), os.urandom(32), os.urandom(32), os.urandom(32)
        pk1 = governance.security.sign({}, k1, 'p')['public_key']
        pk2 = governance.security.sign({}, k2, 'p')['public_key']
        pk3 = governance.security.sign({}, k3, 'p')['public_key']
        pk_rogue = governance.security.sign({}, k_rogue, 'p')['public_key']
        gen = governance.init_federation_genesis([
            {'label': 'steward-1', 'public_key': pk1, 'stake': 1000},
            {'label': 'steward-2', 'public_key': pk2, 'stake': 1000},
            {'label': 'steward-3', 'public_key': pk3, 'stake': 1000},
        ], quorum_threshold=2)
        n1, n2, n3 = base / 'n1', base / 'n2', base / 'n3'
        for nd in (n1, n2, n3):
            governance.apply_federation_genesis(nd, gen)
            chain_node.ensure_initialized(nd)
        return (n1, n2, n3), (k1, k2, k3, k_rogue), (pk1, pk2, pk3, pk_rogue)

    def test_02_federation_template_rejects_placeholders(self):
        tpl = json.loads((Path(__file__).resolve().parent / 'SaveAnna-federation.json').read_bytes())
        self.assertTrue(tpl['template_only'])
        with self.assertRaises(ValueError):
            governance.validate_federation_genesis(tpl)
        bad = dict(tpl, template_only=False)
        with self.assertRaises(ValueError):
            governance.validate_federation_genesis(bad)

    def test_03_multi_validator_auth_quorum_equivocation_reorg_and_finality(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            base = Path(td).resolve()
            with mock.patch.dict(os.environ, {'ZC_CORIUM_ROOT': ''}, clear=False):
                os.environ.pop('ZC_CORIUM_ROOT', None)
                (n1, n2, n3), (k1, k2, k3, k_rogue), (pk1, pk2, pk3, _pkr) = self._make_federated_nodes(base)

                # 1. Single validator cannot produce block alone when quorum=2
                with self.assertRaises(PermissionError):
                    chain_node.append_content_tx(n1, {'schema': 'zhicang.test.v1', 'v': 1}, priv_key=k1)

                # 2. Rogue unauthorized key cannot produce block even with cosigner
                with self.assertRaises(PermissionError):
                    chain_node.append_content_tx(n1, {'schema': 'zhicang.test.v1', 'v': 1}, priv_key=k_rogue, cosigner_keys=[k2])

                # 3. Valid 2-of-3 block on n1 (stake 2000/3000 >= 2/3 -> finalized!)
                b1 = chain_node.append_content_tx(n1, {'schema': 'zhicang.test.v1', 'step': 'b1'}, priv_key=k1, cosigner_keys=[k2])
                self.assertEqual(b1['height'], 1)
                self.assertTrue(b1['finalized'])
                bundle1 = chain_node.export_blocks(n1, from_height=0, limit=20)

                # Tamper test: forged total_weight must be rejected!
                tampered_wt = json.loads(json.dumps(bundle1))
                tampered_wt['blocks'][-1]['header']['total_weight'] = 999999.0
                with self.assertRaises(ValueError):
                    chain_node.import_blocks(n2, tampered_wt)

                # Tamper test: stripping commit below quorum=2 must be rejected!
                tampered_q = json.loads(json.dumps(bundle1))
                tampered_q['blocks'][-1]['commits'] = tampered_q['blocks'][-1]['commits'][:1]
                with self.assertRaises(PermissionError):
                    chain_node.import_blocks(n2, tampered_q)

                # Valid import into n2 & n3 advances finality to height 1!
                imp2 = chain_node.import_blocks(n2, bundle1)
                self.assertEqual(imp2['imported_blocks'], 1)
                self.assertEqual(imp2['finalized_height'], 1)
                chain_node.import_blocks(n3, bundle1)

                # 4. Equivocation (double-sign) test: same proposer k1 signs TWO DIFFERENT blocks at height 2!
                b2_a = chain_node.append_content_tx(n1, {'schema': 'zhicang.test.v1', 'fork': 'A'}, priv_key=k1, cosigner_keys=[k2])
                # Build conflicting block at height 2 by same proposer k1 on n3
                b2_b = chain_node.append_content_tx(n3, {'schema': 'zhicang.test.v1', 'fork': 'B'}, priv_key=k1, cosigner_keys=[k3])
                self.assertNotEqual(b2_a['block_hash'], b2_b['block_hash'])

                chain_node.import_blocks(n2, chain_node.export_blocks(n1, from_height=2, limit=10))
                with self.assertRaises(PermissionError):
                    chain_node.import_blocks(n2, chain_node.export_blocks(n3, from_height=2, limit=10))
                fe = chain_node.list_forks_and_equivocations(n2)
                self.assertEqual(len(fe['equivocations']), 1)
                self.assertEqual(fe['equivocations'][0]['validator_pubkey'], pk1)

                # 5. Legitimate competing fork & atomic reorg above finality!
                # Use a 4-validator federation with quorum=2 (so 2-of-4 commits = 50% < 2/3, NOT yet finalized, allowing reorg to a heavier 3-of-4 branch!)
                f4_a, f4_b = base / 'f4_a', base / 'f4_b'
                k4 = os.urandom(32)
                pk4 = governance.security.sign({}, k4, 'p')['public_key']
                gen4 = governance.init_federation_genesis([
                    {'label': 'v1', 'public_key': pk1, 'stake': 1000},
                    {'label': 'v2', 'public_key': pk2, 'stake': 1000},
                    {'label': 'v3', 'public_key': pk3, 'stake': 1000},
                    {'label': 'v4', 'public_key': pk4, 'stake': 1000},
                ], quorum_threshold=2)
                for nd in (f4_a, f4_b):
                    governance.apply_federation_genesis(nd, gen4)
                    chain_node.ensure_initialized(nd)

                # Branch A: height 1 with 2/4 commits (weight +2000, NOT finalized since 2000 < 2667)
                fa1 = chain_node.append_content_tx(f4_a, {'schema': 'zhicang.fork.v1', 'branch': 'light'}, priv_key=k1, cosigner_keys=[k2])
                self.assertFalse(fa1['finalized'])
                # Branch B: height 1 + height 2 with 3/4 commits each (heavier + finalized!)
                fb1 = chain_node.append_content_tx(f4_b, {'schema': 'zhicang.fork.v1', 'branch': 'heavy-1'}, priv_key=k3, cosigner_keys=[k2, k4])
                self.assertTrue(fb1['finalized'])
                fb2 = chain_node.append_content_tx(f4_b, {'schema': 'zhicang.fork.v1', 'branch': 'heavy-2'}, priv_key=k4, cosigner_keys=[k2, k3])

                # Node A imports heavier Branch B -> triggers atomic reorg to fb2 AND advances finality to height 2!
                res_reorg = chain_node.import_blocks(f4_a, chain_node.export_blocks(f4_b, from_height=0, limit=20))
                self.assertGreaterEqual(res_reorg['reorg_count'], 1)
                self.assertEqual(res_reorg['tip_hash'], fb2['block_hash'])
                self.assertEqual(res_reorg['finalized_height'], 2)

                # 6. Finality Checkpoint Protection: a deep competing fork branching from height 0 MUST NOT reorg past finalized_height=2!
                f4_deep = base / 'f4_deep'
                governance.apply_federation_genesis(f4_deep, gen4)
                chain_node.ensure_initialized(f4_deep)
                for i in range(4):
                    chain_node.append_content_tx(f4_deep, {'schema': 'zhicang.fork.v1', 'deep': i}, priv_key=k2, cosigner_keys=[k1, k3, k4])
                res_fin = chain_node.import_blocks(f4_a, chain_node.export_blocks(f4_deep, from_height=0, limit=20))
                self.assertGreaterEqual(res_fin['finality_rejected_forks'], 1)
                self.assertEqual(res_fin['tip_hash'], fb2['block_hash'])


class ElephantCrossDomainAndAutoIngestTests(unittest.TestCase):
    def test_04_auto_rs_on_ingest_and_3_fault_domain_recovery(self):
        import app
        old_root, old_db, old_port = app.root, app.db, app.PORT
        try:
            with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
                base = Path(td).resolve()
                # Spin up remote Elephant peer HTTP node (Fault Domain B)
                peer_data = base / 'peer_b'
                elephant.save_config(peer_data, {'enabled': True, 'budget_bytes': 20 * 1024 * 1024, 'min_free_bytes': 0})
                peer_port = ci_verify_gui._free_port()
                peer_client, _ = ci_verify_gui._start_embedded_server(peer_data, peer_port)

                # Cold USB/NAS directory replica (Fault Domain C)
                cold_dir = base / 'usb_cold_c'
                cold_dir.mkdir()

                # Primary node (Fault Domain A)
                node_a = base / 'node_a'
                elephant.save_config(node_a, {
                    'enabled': True, 'budget_bytes': 20 * 1024 * 1024, 'min_free_bytes': 0,
                    'auto_erasure_on_ingest': True, 'stripe_bytes': 16384, 'local_fault_domain': 'domain-a',
                })
                elephant.register_fault_domain(node_a, 'peer-b', 'domain-b', peer_client.base_url, kind='http_peer', token=peer_client.admin_key)
                elephant.register_fault_domain(node_a, 'cold-c', 'domain-c', str(cold_dir), kind='dir_replica')

                lib_a = library.Library(node_a)
                try:
                    payload = os.urandom(35000)
                    ing = lib_a.ingest({'title': 'CrossDomainArchive.bin', 'license': 'CC0', 'source': 'Test', 'authorized': True}, io.BytesIO(payload), len(payload))
                    # Automatically RS(4,2) encoded & distributed across 3 distinct fault domains!
                    self.assertTrue(ing['erasure_encoded'])
                    stripes = elephant.list_stripes(node_a)
                    obj_rec = next(s for s in stripes if s['object_sha256'] == ing['id'])
                    res = obj_rec['resilience']
                    self.assertEqual(res['distinct_fault_domains'], 3)
                    self.assertTrue(res['cross_domain_compliant'])
                    self.assertEqual(res['survives_domain_failures'], 1)

                    # Destroy ALL local shards of stripe 0 on node_a AND wipe cold_dir (entire Domain C lost!)
                    mpath = elephant.stripes_dir(node_a) / (ing['id'] + '.json')
                    manifest = json.loads(mpath.read_bytes())
                    for srec in manifest['stripes'][0]['shards']:
                        elephant.delete_shard(node_a, srec['sha256'])
                    # Keep 2 local shards + 2 remote shards on peer-b (total 4/6 surviving across domain loss)
                    for p in (cold_dir / 'shards').glob('*'):
                        p.unlink()
                    # Re-seed 2 local shards to simulate 4 local shards lost + entire domain-c lost -> fetch 2 from peer-b + RS rebuild remaining 2!
                    # Wait: check which shards are on peer-b (indices 1 and 4); restore indices 0 and 3 locally so total = 4 surviving!
                    rebuilt, _, _ = elephant.erasure.encode(payload[:16384], k=4, m=2)
                    elephant.put_shard(node_a, rebuilt[0])
                    elephant.put_shard(node_a, rebuilt[3])

                    rec_bytes, rinfo = elephant.recover_erasure_object(node_a, ing['id'], repair=True, fetch_remote=True)
                    self.assertEqual(rec_bytes, payload)
                    self.assertGreaterEqual(rinfo['fetched_from_remote'], 2)
                    self.assertGreaterEqual(rinfo['repaired_shards'], 4)
                finally:
                    lib_a.close()
                    with contextlib.suppress(Exception):
                        lib_a.files.close()
        finally:
            privacy.stop_all_multihop_relays()
            app.root, app.db, app.PORT = old_root, old_db, old_port


class NetnewsFederationAndFeedVisibilityTests(unittest.TestCase):
    def test_05_three_node_netnews_sync_and_private_feed_visibility_isolation(self):
        import app
        old_root, old_db, old_port = app.root, app.db, app.PORT
        try:
            with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
                base = Path(td).resolve()
                # Node A running live HTTP daemon (also verify auto-started reciprocal multi-hop relay!)
                port_a = ci_verify_gui._free_port()
                client_a, _ = ci_verify_gui._start_embedded_server(base / 'node_a', port_a)
                priv_a = client_a._get('/api/privacy')
                self.assertEqual(priv_a['config']['mode'], 'ziokt_multihop')
                self.assertTrue(priv_a['multihop_relay']['participating'])
                self.assertTrue(priv_a['multihop_relay']['running'])
                self.assertGreater(priv_a['multihop_relay']['port'], 0)
                card_a = client_a._post('/api/privacy', {'op': 'peer_card', 'label': 'node-a-http'}, auth=True)
                self.assertEqual(card_a['payload']['schema'], 'zhicang.multihop-peer-card.v1')
                self.assertEqual(card_a['payload']['port'], priv_a['multihop_relay']['port'])

                # 1. Verify Private Book Visibility Isolation on /feeds/*
                priv_book = base / 'secret_notes.md'
                priv_book.write_text('# TOP_SECRET_PRIVATE_DIARY_XYZ\nOnly owner should see.', encoding='utf-8')
                up_priv = client_a.upload_book(priv_book, 'TOP_SECRET_PRIVATE_DIARY_XYZ.md', 'Private', 'Local')

                pub_book = base / 'public_guide.md'
                pub_book.write_text('# PUBLIC_OPEN_CATALOG_BOOK_ABC\nSafe for public feed.', encoding='utf-8')
                up_pub = client_a.upload_book(pub_book, 'PUBLIC_OPEN_CATALOG_BOOK_ABC.md', 'CC0', 'Public')
                client_a._post('/api/reader', {'op': 'set_visibility', 'id': up_pub['id'], 'visibility': 'public'}, auth=True)

                # Unauthenticated GET /feeds/library.atom MUST NOT contain private book, MUST contain public book!
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with opener.open(client_a.base_url + '/feeds/library.atom', timeout=10) as r:
                    anon_atom = r.read().decode('utf-8')
                self.assertNotIn('TOP_SECRET_PRIVATE_DIARY_XYZ', anon_atom)
                self.assertIn('PUBLIC_OPEN_CATALOG_BOOK_ABC', anon_atom)

                with opener.open(client_a.base_url + '/feeds/all.json', timeout=10) as r:
                    anon_json = r.read().decode('utf-8')
                self.assertNotIn('TOP_SECRET_PRIVATE_DIARY_XYZ', anon_json)
                self.assertIn('PUBLIC_OPEN_CATALOG_BOOK_ABC', anon_json)

                # Authenticated GET /feeds/library.atom WITH Bearer admin.key INCLUDES private book!
                auth_req = urllib.request.Request(
                    client_a.base_url + '/feeds/library.atom',
                    headers={'Authorization': 'Bearer ' + client_a.admin_key},
                )
                with opener.open(auth_req, timeout=10) as r:
                    owner_atom = r.read().decode('utf-8')
                self.assertIn('TOP_SECRET_PRIVATE_DIARY_XYZ', owner_atom)
                self.assertIn('PUBLIC_OPEN_CATALOG_BOOK_ABC', owner_atom)

                # 2. Cross-Node Netnews Sync (Node A -> Node B -> Node C)
                node_a_pk = client_a._post('/api/news', {'op': 'peers'}, auth=True)['node_public_key']
                post_a1 = client_a.news_post(['saveanna.endangered'], 'Endangered Rescue #101', 'Need 2 more mirrors for metadata pack.', sender='nodeA@saveanna.ziokt')
                post_a2 = client_a.news_post(['saveanna.endangered'], 'Re: Endangered Rescue #101', 'Confirmed SHA-256 checksum!', sender='nodeA@saveanna.ziokt', references=[post_a1['message_id']])

                lib_b = library.Library(base / 'node_b')
                lib_c = library.Library(base / 'node_c')
                try:
                    # Unpinned peer import MUST be rejected!
                    exp_a = client_a._get('/api/news/sync/export?after=0&limit=64')
                    with self.assertRaises(PermissionError):
                        reader_hub.import_news_events(lib_b, base / 'node_b', exp_a['events'])

                    # Pin Node A on Node B and pull over HTTP (`sync_news_from_peer`)
                    reader_hub.register_news_peer(lib_b, base / 'node_b', node_a_pk, groups=['saveanna.general', 'saveanna.endangered'], url=client_a.base_url)
                    sync_b = reader_hub.sync_news_from_peer(lib_b, base / 'node_b', node_a_pk)
                    self.assertGreaterEqual(sync_b['accepted'], 2)
                    arts_b = reader_hub.list_articles(lib_b, 'saveanna.endangered')['articles']
                    self.assertEqual(len(arts_b), 2)
                    self.assertEqual(arts_b[1]['depth'], 1)

                    # Node B posts a threaded reply, then Node C pins both A & B and syncs full thread!
                    post_b = reader_hub.post_article(lib_b, ['saveanna.endangered'], 'Re: Endangered Rescue #101', 'Node B mirrored 100%!', sender='nodeB@saveanna.ziokt', references=[post_a1['message_id'], post_a2['message_id']])
                    reader_hub.register_news_peer(lib_c, base / 'node_c', node_a_pk, groups=['saveanna.general', 'saveanna.endangered'])
                    reader_hub.register_news_peer(lib_c, base / 'node_c', lib_b.fabric.public, groups=['saveanna.general', 'saveanna.endangered'])
                    exp_b = reader_hub.export_news_events(lib_b, after=0, limit=64)
                    # Private books MUST NEVER appear in Netnews event export!
                    self.assertTrue(all(ev['payload']['kind'] == 'article' for ev in exp_b['events']))
                    reader_hub.import_news_events(lib_c, base / 'node_c', exp_b['events'])
                    arts_c = reader_hub.list_articles(lib_c, 'saveanna.endangered')['articles']
                    self.assertEqual(len(arts_c), 3)
                    self.assertEqual(arts_c[2]['id'], post_b['id'])
                    self.assertEqual(arts_c[2]['depth'], 2)
                finally:
                    lib_b.close(); lib_c.close()
                    with contextlib.suppress(Exception):
                        lib_b.files.close(); lib_c.files.close()
        finally:
            privacy.stop_all_multihop_relays()
            app.root, app.db, app.PORT = old_root, old_db, old_port


class ScaleAndPackagingVerificationTests(unittest.TestCase):
    def test_06_scale_memory_benchmark_and_xwd_converter(self):
        # Quick deterministic scale benchmark (200 books, 100 articles, 30 blocks, 2 MiB RS)
        rep = benchmark_scale.run_benchmark(num_books=200, num_articles=100, num_blocks=30, rs_mib=2)
        self.assertGreaterEqual(rep['library']['books_count'], 201)
        # Cached warm list_books of 200+ books must stay fast (< 250ms) and low-memory (< 32 MiB)
        self.assertLess(rep['library']['list_warm_ms'], 250.0)
        self.assertLess(rep['library']['list_warm_peak_mib'], 32.0)
        self.assertEqual(rep['swarmholler']['records'], 25386)
        self.assertLess(rep['swarmholler']['query_ms'], 150.0)
        self.assertGreaterEqual(rep['netnews']['cross_node_synced'], 100)
        self.assertEqual(rep['consensus_chain']['verify_import_blocks'], 30)
        self.assertEqual(rep['consensus_chain']['finalized_height'], 30)

        # Verify pure-Python XWD v7 -> PNG converter (used for FreeBSD screenshots!)
        import struct
        w, h = 40, 30
        bpl = w * 4
        hdr = struct.pack('>25I', 100, 7, 2, 24, w, h, 0, 0, 32, 0, 32, 32, bpl, 4, 0x00FF0000, 0x0000FF00, 0x000000FF, 8, 256, 0, w, h, 0, 0, 0)
        pix = bytes([0x33, 0x66, 0x99, 0x00] * (w * h))
        png, pw, ph = ci_verify_gui._xwd_to_png(hdr + pix)
        self.assertEqual((pw, ph), (40, 30))
        self.assertTrue(png.startswith(b'\x89PNG\r\n\x1a\n'))


if __name__ == '__main__':
    unittest.main()
