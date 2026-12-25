import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import app
import attest
import bt_policy
import identity
import mcp


class BtPolicyTest(unittest.TestCase):
    def test_defaults_are_conservative(self):
        with patch.dict(os.environ, {}, clear=False):
            p = bt_policy.env_defaults()
        self.assertFalse(p['enable_upnp'])
        self.assertFalse(p['enable_natpmp'])
        self.assertFalse(p['enable_lsd'])
        self.assertTrue(p['enable_dht'])
        self.assertEqual(p['upload_limit_kib'], 0)
        self.assertEqual(p['download_limit_kib'], 0)
        self.assertEqual(p['stall_retry_seconds'], 600)

    def test_env_and_file_persistence(self):
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / 'private' / 'bt-policy.json'
            with patch.dict(os.environ, {
                'ZC_BT_UPLOAD_KIB': '512',
                'ZC_BT_UPNP': '1',
                'ZC_BT_MAX_CONNS': '80',
            }):
                p = bt_policy.load(target)
                self.assertEqual(p['upload_limit_kib'], 512)
                self.assertTrue(p['enable_upnp'])
                self.assertEqual(p['connections_limit'], 80)

                saved = bt_policy.save({
                    'download_limit_kib': 1024,
                    'active_downloads': 2,
                    'active_seeds': 5,
                    'enable_natpmp': True,
                    'stall_retry_seconds': 300,
                }, target)
                self.assertEqual(saved['download_limit_kib'], 1024)
                self.assertTrue(saved['enable_natpmp'])
                self.assertEqual(bt_policy.load(target)['active_seeds'], 5)

    def test_validation_rejects_bad_inputs(self):
        for bad in (
            {'unknown': 1},
            {'upload_limit_kib': -1},
            {'upload_limit_kib': True},
            {'enable_upnp': 'maybe'},
            {'external_ip': 'not-an-ip'},
        ):
            with self.assertRaises(ValueError):
                bt_policy.validate(bad)

    def test_session_settings_mapping(self):
        p = bt_policy.validate({
            'upload_limit_kib': 256,
            'download_limit_kib': 512,
            'connections_limit': 64,
            'active_downloads': 2,
            'active_seeds': 4,
            'enable_upnp': True,
            'enable_natpmp': False,
            'enable_lsd': True,
        })
        cfg = bt_policy.session_settings(p, listen_interfaces='127.0.0.1:0')
        self.assertEqual(cfg['upload_rate_limit'], 256 * 1024)
        self.assertEqual(cfg['download_rate_limit'], 512 * 1024)
        self.assertEqual(cfg['connections_limit'], 64)
        self.assertEqual(cfg['active_downloads'], 2)
        self.assertEqual(cfg['active_seeds'], 4)
        self.assertTrue(cfg['enable_upnp'])
        self.assertFalse(cfg['enable_natpmp'])
        self.assertTrue(cfg['enable_lsd'])
        self.assertEqual(cfg['listen_interfaces'], '127.0.0.1:0')


class AttestationTest(unittest.TestCase):
    SHA = 'a' * 64
    BTIH = 'b' * 40

    def _key(self):
        return os.urandom(32)

    def test_quorum_dedupe_self_exclusion_and_ttl(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            k_subject = self._key()
            k_obs1 = self._key()
            k_obs2 = self._key()
            pub_subject = identity.security.sign({}, k_subject, attest.DOMAIN)['public_key']

            # Self-witness should NOT count toward witness_count
            env_self = attest.create_observation(
                k_subject, 'SaveAnna', self.SHA, self.BTIH, 1000, 1000,
                verified=True, subject_key=pub_subject, observed_at=2000,
            )
            s = attest.record(d, env_self, now=2010)
            self.assertEqual(s['status'], 'unverified')
            self.assertEqual(s['witness_count'], 0)
            self.assertEqual(s['self_report_count'], 1)

            # First distinct witness -> single_witness
            env1 = attest.create_observation(
                k_obs1, 'SaveAnna', self.SHA, self.BTIH, 1000, 1000,
                verified=True, subject_key=pub_subject, observed_at=2005,
            )
            s = attest.record(d, env1, now=2010)
            self.assertEqual(s['status'], 'single_witness')
            self.assertEqual(s['witness_count'], 1)

            # Duplicate from same observer still counts as 1
            env1_dup = attest.create_observation(
                k_obs1, 'SaveAnna', self.SHA, self.BTIH, 1000, 1000,
                verified=True, subject_key=pub_subject, observed_at=2008,
            )
            s = attest.record(d, env1_dup, now=2010)
            self.assertEqual(s['witness_count'], 1)

            # Second distinct witness -> cross_verified
            env2 = attest.create_observation(
                k_obs2, 'SaveAnna', self.SHA, self.BTIH, 1000, 1000,
                verified=True, subject_key=pub_subject, observed_at=2009,
            )
            s = attest.record(d, env2, now=2010)
            self.assertEqual(s['status'], 'cross_verified')
            self.assertEqual(s['witness_count'], 2)

            # Expired after TTL
            s_expired = attest.summarize(d, ttl=60, now=3000)
            self.assertEqual(s_expired['status'], 'unverified')
            self.assertEqual(s_expired['witness_count'], 0)

    def test_tampered_envelope_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            env = attest.create_observation(
                self._key(), 'SaveAnna', self.SHA, self.BTIH, 1000, 1000,
                verified=True, observed_at=2000,
            )
            env['payload']['bytes_verified'] = 999999
            with self.assertRaises(identity.security.ProtocolError):
                attest.record(Path(td), env, now=2010)


class IntegrationTest(unittest.TestCase):
    def test_mcp_reports_v07_and_new_tools(self):
        init = mcp.respond({'method': 'initialize', 'params': {}})
        self.assertEqual(init['serverInfo']['version'], identity.VERSION)
        tools = {t['name'] for t in mcp.respond({'method': 'tools/list'})['tools']}
        self.assertIn('bt-policy', tools)
        self.assertIn('attestations', tools)

    def test_export_public_replaces_all_placeholders(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            out = d / 'public.html'
            with patch.object(app, 'root', d), patch.object(app, 'db', d / 'snapshot.json'):
                (d / 'snapshot.json').write_bytes((Path(__file__).resolve().parent / 'assets' / 'seed.json').read_bytes())
                app.export_public(out)
            html = out.read_text(encoding='utf-8')
            for marker in ('__MESH__', '__ATTEST__', '__POLICY__', '__CONTRIBUTION__', '__SNAPSHOT__'):
                self.assertNotIn(marker, html)
            self.assertIn(identity.VERSION, html)


if __name__ == '__main__':
    unittest.main()
