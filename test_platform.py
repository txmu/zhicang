import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import identity
import install_zsa
import mcp
import platform_compat as pc


class CrossPlatformTest(unittest.TestCase):
    def test_portable_confined_files_security_and_io(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'ufs'
            cf = pc.PortableConfinedFiles(root)
            data = b'zhicang-cross-platform-payload' * 10
            existed = cf.put(['abc123'], io.BytesIO(data), len(data))
            self.assertFalse(existed)
            with cf.open(['abc123']) as f:
                self.assertEqual(f.read(), data)

            # Reject Windows reserved device names, traversal, hidden files, separators
            for bad in (['CON'], ['nul.txt'], ['COM1'], ['..'], ['.hidden'], ['a/b'], ['a\\b'], ['a:b']):
                with self.assertRaises(ValueError):
                    cf.put(bad, io.BytesIO(b'x'), 1)

            # Reject symlink inside root (skip if host OS disallows unprivileged symlinks)
            link = root / 'evil_link'
            target = Path(td) / 'outside.txt'
            target.write_bytes(b'secret')
            try:
                link.symlink_to(target)
            except OSError:
                pass
            else:
                with self.assertRaises(PermissionError):
                    cf.open(['evil_link'])

            cf.delete(['abc123'])
            with self.assertRaises(FileNotFoundError):
                cf.open(['abc123'])

    def test_default_data_dir_across_os(self):
        with patch.dict(os.environ, {'LOCALAPPDATA': '/tmp/win-local'}, clear=False):
            os.environ.pop('ZC_DATA', None)
            with patch.object(pc, 'IS_WINDOWS', True), patch.object(pc, 'IS_MACOS', False), patch.object(pc, 'IS_BSD', False):
                p = pc.default_data_dir()
                self.assertEqual(p.parts[-2:], ('Zhicang', 'data'))
            with patch.object(pc, 'IS_WINDOWS', False), patch.object(pc, 'IS_MACOS', True), patch.object(pc, 'IS_BSD', False):
                p = pc.default_data_dir()
                self.assertIn('Application Support', str(p))
            with patch.object(pc, 'IS_WINDOWS', False), patch.object(pc, 'IS_MACOS', False), patch.object(pc, 'IS_BSD', True):
                p = pc.default_data_dir()
                self.assertEqual(p.parts[-2:], ('zhicang', 'data'))

    def test_preallocate_and_allocated_bytes_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / 'reserve'
            # Simulate missing posix_fallocate (Windows / macOS / OpenBSD)
            with patch.object(os, 'posix_fallocate', create=True, side_effect=OSError('not supported')):
                pc.preallocate_file(f, 4096)
            self.assertEqual(f.stat().st_size, 4096)
            self.assertGreaterEqual(pc.allocated_bytes(f), 0)

    def test_binary_magic_detection(self):
        with tempfile.TemporaryDirectory() as td:
            pe = Path(td) / 'etp.exe'
            pe.write_bytes(b'MZ\x90\x00' + b'\x00' * 16)
            macho = Path(td) / 'etp-mac'
            macho.write_bytes(b'\xcf\xfa\xed\xfe' + b'\x00' * 16)
            elf = Path(td) / 'etp-elf'
            elf.write_bytes(b'\x7fELF' + b'\x00' * 16)

            with patch.object(pc, 'IS_WINDOWS', True), patch.object(pc, 'IS_MACOS', False):
                self.assertTrue(pc.binary_matches_host(pe))
                self.assertFalse(pc.binary_matches_host(elf))
            with patch.object(pc, 'IS_WINDOWS', False), patch.object(pc, 'IS_MACOS', True):
                self.assertTrue(pc.binary_matches_host(macho))
                self.assertFalse(pc.binary_matches_host(elf))
            with patch.object(pc, 'IS_WINDOWS', False), patch.object(pc, 'IS_MACOS', False):
                self.assertTrue(pc.binary_matches_host(elf))
                self.assertFalse(pc.binary_matches_host(pe))

    def test_capabilities_and_mcp_platform_tool(self):
        caps = pc.capabilities(Path(__file__).resolve().parent)
        self.assertEqual(caps['system'], pc.SYSTEM)
        for os_name in ('Linux', 'Windows', 'macOS (Darwin)', 'FreeBSD', 'OpenBSD', 'NetBSD'):
            self.assertIn(os_name, caps['supported_os'])
        self.assertTrue(caps['features']['core_archive'])
        self.assertTrue(caps['features']['bagit_rfc8493'])

        self.assertEqual(identity.VERSION, install_zsa.VERSION)
        init = mcp.respond({'method': 'initialize', 'params': {}})
        self.assertEqual(init['serverInfo']['version'], identity.VERSION)
        tools = {t['name'] for t in mcp.respond({'method': 'tools/list'})['tools']}
        self.assertGreaterEqual(len(tools), 16)
        self.assertIn('platform', tools)


if __name__ == '__main__':
    unittest.main()
